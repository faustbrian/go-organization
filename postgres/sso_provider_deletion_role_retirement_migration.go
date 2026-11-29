package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDeletionRoleRetirementMigrationSource expands the installed
// ProviderRoleSourceDeletionMigrationSource with retained link disposition and
// one exact source-owned progress row. Apply Version, commit, then apply
// ValidationVersion, and build IndexVersion outside a transaction before enabling
// retirement. Existing grant values are not rewritten or backfilled. Old grant
// writers retain their signatures and active-source replacement behavior.
//
// All steps are forward-only. Reverting application code must retain the marker,
// admission guards and checkpoint. A failed concurrent build must be reconciled
// explicitly; an absent/invalid index denies runtime retirement.
type SSOProviderDeletionRoleRetirementMigrationSource struct {
	// Version identifies the schema expansion step.
	Version migrations.Version
	// ValidationVersion identifies the separate constraint validation step.
	ValidationVersion migrations.Version
	// IndexVersion identifies the concurrent inventory-index build.
	IndexVersion migrations.Version
}

// Load returns detached bounded-lock expansion, separately committed validation,
// and a concurrent provider-leading ordered index. It contacts no storage.
func (s SSOProviderDeletionRoleRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= s.ValidationVersion || s.ValidationVersion >= s.IndexVersion || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	steps := []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
		sql     string
	}{
		{s.Version, "organization_provider_role_retirement", migrations.TransactionModeDefault, ssoProviderRoleRetirementSchemaSQL},
		{s.ValidationVersion, "organization_provider_role_retirement_validation", migrations.TransactionModeDefault, ssoProviderRoleRetirementValidationSQL},
		{s.IndexVersion, "organization_provider_role_retirement_inventory", migrations.TransactionModeNone, ssoProviderRoleRetirementIndexSQL},
	}
	result := make([]migrations.Migration, 0, len(steps))
	for _, step := range steps {
		migration, err := migrations.NewMigration(step.version, step.name, step.mode, step.sql, "")
		if err != nil {
			return nil, organization.ErrUnavailable
		}
		result = append(result, migration)
	}
	return result, nil
}

const ssoProviderRoleRetirementIndexSQL = `CREATE INDEX CONCURRENTLY organization_provider_role_retirement_inventory
ON organization.provider_role_grants(tenant_id,organization_id,provider_id,user_id COLLATE "C");`

const ssoProviderRoleRetirementValidationSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE organization.provider_role_grants VALIDATE CONSTRAINT organization_provider_role_retirement_shape;`

const ssoProviderRoleRetirementSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
ALTER TABLE organization.provider_role_grants
 ADD COLUMN retired_deletion_cascade_id bytea,
 ADD CONSTRAINT organization_provider_role_retirement_shape CHECK (
  retired_deletion_cascade_id IS NULL OR (octet_length(retired_deletion_cascade_id)=16
   AND retired_deletion_cascade_id<>decode(repeat('00',16),'hex'))
 ) NOT VALID;
CREATE TABLE organization.provider_role_retirements (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 provider_id identity.directory_id NOT NULL,
 cascade_id bytea NOT NULL CHECK (octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
 cascade_generation identity.version NOT NULL,
 source_generation identity.version NOT NULL,
 mapping_version identity.version NOT NULL,
 revision numeric(20,0) NOT NULL DEFAULT 0 CHECK (revision>=0 AND revision<=18446744073709551615),
 after_user_id text COLLATE "C" NOT NULL DEFAULT '' CHECK (after_user_id='' OR (octet_length(after_user_id)<=128 AND after_user_id !~ '[[:cntrl:] ]')),
 exhausted boolean NOT NULL DEFAULT false,
 PRIMARY KEY(tenant_id,organization_id,provider_id),
 FOREIGN KEY(tenant_id,organization_id,provider_id) REFERENCES organization.provider_role_sources(tenant_id,organization_id,provider_id)
);
CREATE FUNCTION organization.guard_provider_role_retirement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $guard$
DECLARE
 source_cascade bytea;
 source_active boolean;
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.retired_deletion_cascade_id IS NOT NULL THEN
   RAISE EXCEPTION 'new provider link cannot invent retirement history' USING ERRCODE='23514';
  END IF;
  SELECT deletion_cascade_id,active INTO source_cascade,source_active FROM organization.provider_role_sources
   WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND provider_id=NEW.provider_id;
 ELSE
  SELECT deletion_cascade_id,active INTO source_cascade,source_active FROM organization.provider_role_sources
   WHERE tenant_id=OLD.tenant_id AND organization_id=OLD.organization_id AND provider_id=OLD.provider_id;
  IF OLD.retired_deletion_cascade_id IS NOT NULL THEN
   IF TG_OP='DELETE' THEN
    RAISE EXCEPTION 'retired provider link history is retained' USING ERRCODE='23514';
   END IF;
   IF NEW IS DISTINCT FROM OLD THEN
    RAISE EXCEPTION 'retired provider link history is immutable' USING ERRCODE='23514';
   END IF;
   RETURN NEW;
  END IF;
 END IF;
 IF source_cascade IS NOT NULL THEN
  IF TG_OP<>'UPDATE' THEN
   RAISE EXCEPTION 'deleted provider cannot add or erase links' USING ERRCODE='23514';
  END IF;
  IF source_active OR NEW.retired_deletion_cascade_id IS DISTINCT FROM source_cascade
   OR (to_jsonb(NEW)-'retired_deletion_cascade_id') IS DISTINCT FROM (to_jsonb(OLD)-'retired_deletion_cascade_id') THEN
   RAISE EXCEPTION 'deleted provider permits only exact retained retirement' USING ERRCODE='23514';
  END IF;
 ELSIF TG_OP<>'DELETE' AND NEW.retired_deletion_cascade_id IS NOT NULL THEN
  RAISE EXCEPTION 'retirement requires a permanent source tombstone' USING ERRCODE='23514';
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER organization_provider_role_retirement_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.provider_role_grants
FOR EACH ROW EXECUTE FUNCTION organization.guard_provider_role_retirement();
CREATE FUNCTION organization.fence_provider_role_retirement_admission() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $fence$
DECLARE
 source_cascade bytea;
BEGIN
 -- Native SSO final provider fences run before deferred triggers. Acquiring
 -- SHARE here, rather than during the callback grant write, preserves that
 -- provider-before-source order and closes a concurrent deletion admission.
 IF TG_OP='DELETE' THEN
  SELECT deletion_cascade_id INTO source_cascade FROM organization.provider_role_sources
   WHERE tenant_id=OLD.tenant_id AND organization_id=OLD.organization_id AND provider_id=OLD.provider_id FOR SHARE;
  IF NOT FOUND OR source_cascade IS NOT NULL THEN
   RAISE EXCEPTION 'deleted provider link history cannot be erased' USING ERRCODE='23514';
  END IF;
  RETURN NULL;
 END IF;
 IF TG_OP='UPDATE' AND (NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
  OR NEW.organization_id IS DISTINCT FROM OLD.organization_id OR NEW.provider_id IS DISTINCT FROM OLD.provider_id) THEN
  SELECT deletion_cascade_id INTO source_cascade FROM organization.provider_role_sources
   WHERE tenant_id=OLD.tenant_id AND organization_id=OLD.organization_id AND provider_id=OLD.provider_id FOR SHARE;
  IF NOT FOUND OR source_cascade IS NOT NULL THEN
   RAISE EXCEPTION 'deleted provider link cannot be reattached' USING ERRCODE='23514';
  END IF;
 END IF;
 SELECT deletion_cascade_id INTO source_cascade FROM organization.provider_role_sources
  WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND provider_id=NEW.provider_id FOR SHARE;
 IF NOT FOUND OR NEW.retired_deletion_cascade_id IS DISTINCT FROM source_cascade THEN
  RAISE EXCEPTION 'provider link no longer matches source disposition' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END;
$fence$;
CREATE CONSTRAINT TRIGGER organization_provider_role_retirement_admission
AFTER INSERT OR UPDATE OR DELETE ON organization.provider_role_grants DEFERRABLE INITIALLY DEFERRED
FOR EACH ROW EXECUTE FUNCTION organization.fence_provider_role_retirement_admission();
CREATE FUNCTION organization.guard_provider_role_retirement_checkpoint() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $checkpoint$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'provider role retirement checkpoint is retained' USING ERRCODE='23514';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.revision<>0 OR NEW.after_user_id<>'' OR NEW.exhausted THEN
   RAISE EXCEPTION 'provider role retirement must start at its first link' USING ERRCODE='23514';
  END IF;
 ELSE
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.organization_id IS DISTINCT FROM OLD.organization_id
   OR NEW.provider_id IS DISTINCT FROM OLD.provider_id OR NEW.cascade_id IS DISTINCT FROM OLD.cascade_id
   OR NEW.cascade_generation IS DISTINCT FROM OLD.cascade_generation OR NEW.source_generation IS DISTINCT FROM OLD.source_generation
   OR NEW.mapping_version IS DISTINCT FROM OLD.mapping_version OR OLD.exhausted OR OLD.revision=18446744073709551615
   OR NEW.revision<>OLD.revision+1 OR NEW.after_user_id<OLD.after_user_id THEN
   RAISE EXCEPTION 'provider role retirement checkpoint cannot rewind or change scope' USING ERRCODE='23514';
  END IF;
 END IF;
 PERFORM 1 FROM organization.provider_role_sources WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id
  AND provider_id=NEW.provider_id AND deletion_cascade_id=NEW.cascade_id AND NOT active
  AND generation=NEW.source_generation AND mapping_version=NEW.mapping_version FOR SHARE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'provider role retirement source differs' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$checkpoint$;
CREATE TRIGGER organization_provider_role_retirement_checkpoint_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.provider_role_retirements
FOR EACH ROW EXECUTE FUNCTION organization.guard_provider_role_retirement_checkpoint();`
