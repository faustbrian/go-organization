package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDirectoryInventoryMigrationSource optionally fences directory grant
// writes after permanent provider deletion and adds provider-leading inventory
// indexes. Allocate these four ordered versions after the directory membership,
// directory team grant and ProviderRoleSourceDeletionMigrationSource histories.
// Commit each guard migration separately before building the indexes, and apply
// all four before enabling provider directory inventory readers.
//
// The guards inspect each changed row only at transaction completion. Ordinary
// pre-deletion writes, including sources without a provider projection, remain
// valid. After deletion only exact active-to-inactive successor-version updates
// are admitted. Existing rows are neither rewritten nor backfilled, and reverting
// application code must retain the guards and provenance; no Down is provided.
//
// Each index is one nontransactional concurrent statement. Use the migration
// runner's bounded session timeout policy rather than adding session SETs here.
// An interrupted build may retain an invalid index: reconcile its validity and
// explicitly drop/rebuild it before resuming; IF NOT EXISTS must not adopt it.
type SSOProviderDirectoryInventoryMigrationSource struct {
	MembershipGuardVersion uint64
	TeamGuardVersion       uint64
	MembershipIndexVersion uint64
	TeamIndexVersion       uint64
}

// Load returns two bounded transactional guard installations followed by two
// separate concurrent index builds. It validates history before context errors,
// returns detached deterministic migrations, and never contacts storage.
func (s SSOProviderDirectoryInventoryMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.MembershipGuardVersion == 0 || s.MembershipGuardVersion >= s.TeamGuardVersion || s.TeamGuardVersion >= s.MembershipIndexVersion || s.MembershipIndexVersion >= s.TeamIndexVersion || s.TeamIndexVersion > math.MaxInt64 {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	steps := []struct {
		version uint64
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.MembershipGuardVersion, "organization_directory_membership_provider_inventory_guard", migrations.TransactionModeDefault, ssoProviderDirectoryMembershipInventoryGuardSQL},
		{s.TeamGuardVersion, "organization_directory_team_provider_inventory_guard", migrations.TransactionModeDefault, ssoProviderDirectoryTeamInventoryGuardSQL},
		{s.MembershipIndexVersion, "organization_directory_membership_provider_inventory", migrations.TransactionModeNone, ssoProviderDirectoryMembershipInventoryIndexSQL},
		{s.TeamIndexVersion, "organization_directory_team_provider_inventory", migrations.TransactionModeNone, ssoProviderDirectoryTeamInventoryIndexSQL},
	}
	result := make([]migrations.Migration, 0, len(steps))
	for _, step := range steps {
		migration, err := migrations.NewMigration(migrations.Version(step.version), step.name, step.mode, step.sql, "")
		if err != nil {
			return nil, organization.ErrUnavailable
		}
		result = append(result, migration)
	}
	return result, nil
}

const ssoProviderDirectoryMembershipInventoryIndexSQL = `CREATE INDEX CONCURRENTLY organization_directory_membership_provider_inventory
ON organization.directory_membership_grants(tenant_id,organization_id,provider_id,user_id,member_version,connection_id) WHERE active;`

const ssoProviderDirectoryTeamInventoryIndexSQL = `CREATE INDEX CONCURRENTLY organization_directory_team_provider_inventory
ON organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id) WHERE active;`

const ssoProviderDirectoryMembershipInventoryGuardSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE FUNCTION organization.guard_directory_provider_inventory() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
DECLARE
 old_cascade bytea;
 new_cascade bytea;
 organization_moved boolean:=false;
BEGIN
 IF TG_OP='UPDATE' THEN
  organization_moved:=NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
   OR NEW.organization_id IS DISTINCT FROM OLD.organization_id;
 END IF;
 -- The permanent deletion projector advances this exact organization under
 -- NO KEY UPDATE, even when no provider projection existed. Locking its parent
 -- first also fences that absent-source case without requiring a projection.
 -- Native writers already hold their organization lock before source writes.
 IF organization_moved THEN
  -- Native APIs never move organization scope. Refuse a conflicting raw move
  -- instead of imposing a new cross-organization lock order on their owners.
  PERFORM 1 FROM organization.organizations
   WHERE tenant_id=OLD.tenant_id AND organization_id=OLD.organization_id FOR SHARE NOWAIT;
  PERFORM 1 FROM organization.organizations
   WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id FOR SHARE NOWAIT;
 ELSIF TG_OP='DELETE' THEN
  PERFORM 1 FROM organization.organizations
   WHERE tenant_id=OLD.tenant_id AND organization_id=OLD.organization_id FOR SHARE;
 ELSE
  PERFORM 1 FROM organization.organizations
   WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id FOR SHARE;
 END IF;
 IF TG_OP<>'INSERT' THEN
  SELECT deletion_cascade_id INTO old_cascade FROM organization.provider_role_sources
   WHERE tenant_id=OLD.tenant_id AND organization_id=OLD.organization_id AND provider_id=OLD.provider_id;
 END IF;
 IF TG_OP<>'DELETE' THEN
  SELECT deletion_cascade_id INTO new_cascade FROM organization.provider_role_sources
   WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND provider_id=NEW.provider_id;
 END IF;
 IF old_cascade IS NULL AND new_cascade IS NULL THEN
  RETURN NULL;
 END IF;
 IF TG_OP<>'UPDATE' THEN
  RAISE EXCEPTION 'deleted provider directory history cannot be added or erased' USING ERRCODE='23514';
 END IF;
 IF NOT OLD.active OR NEW.active OR OLD.version=18446744073709551615
  OR NEW.version<>OLD.version+1
  OR (to_jsonb(NEW)-'active'-'version') IS DISTINCT FROM (to_jsonb(OLD)-'active'-'version') THEN
  RAISE EXCEPTION 'deleted provider permits only exact directory grant retirement' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END;
$guard$;
CREATE CONSTRAINT TRIGGER organization_directory_membership_provider_inventory_guard
AFTER INSERT OR UPDATE OR DELETE ON organization.directory_membership_grants
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION organization.guard_directory_provider_inventory();`

const ssoProviderDirectoryTeamInventoryGuardSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE CONSTRAINT TRIGGER organization_directory_team_provider_inventory_guard
AFTER INSERT OR UPDATE OR DELETE ON organization.directory_team_grants
DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION organization.guard_directory_provider_inventory();`
