package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// PrivacyExportVisibilityMigrationSource optionally tracks the committed native
// organization and retained membership projection using existing tenant
// serialization. Allocate Version after the installed organization migrations;
// install before enabling any reader that requires this visibility. Existing
// tenant rows receive the exact installation baseline, not reconstructed history.
// A bigint exhaustion, missing tracker or missing runtime storage privilege
// aborts the original mutation. No published migration or authority epoch changes.
// Recovery is roll-forward; resetting the counter would invalidate saved cuts.
type PrivacyExportVisibilityMigrationSource struct{ Version migrations.Version }

func (s PrivacyExportVisibilityMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	migration, err := migrations.NewMigration(s.Version, "organization_privacy_export_visibility", migrations.TransactionModeDefault, privacyExportVisibilitySQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{migration}, nil
}

// Every native portable-data writer takes tenant_locks before its native row
// locks (apply.go, invitation_apply.go, directory_membership_work.go and
// jit_membership.go). Reusing that row retains its existing commit order. The
// marker reserves the installed state, including provably never-written tenants;
// it is not an event position and no reader is permitted to advance it.
const privacyExportVisibilitySQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
LOCK TABLE organization.tenant_locks IN ACCESS EXCLUSIVE MODE;
LOCK TABLE organization.organizations, organization.memberships IN SHARE ROW EXCLUSIVE MODE;
DO $qualified$ BEGIN
 IF EXISTS (
  SELECT 1 FROM organization.organizations o
  LEFT JOIN organization.tenant_locks t ON t.tenant_id=o.tenant_id
  WHERE t.tenant_id IS NULL
 ) THEN
  RAISE EXCEPTION 'organization privacy visibility requires native tenant tracking' USING ERRCODE='23514';
 END IF;
END $qualified$;
-- A constrained domain would rewrite the existing table. The constant bigint
-- default is metadata-only; transition guards below own its positive range.
ALTER TABLE organization.tenant_locks ADD COLUMN privacy_export_visibility bigint NOT NULL DEFAULT 1;
CREATE TABLE organization.privacy_export_visibility_installation(
 singleton boolean PRIMARY KEY CHECK(singleton),
 baseline bigint NOT NULL CHECK(baseline=1)
);
INSERT INTO organization.privacy_export_visibility_installation(singleton,baseline) VALUES(true,1);
CREATE FUNCTION organization.guard_privacy_export_visibility_installation() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $installation$
BEGIN
 RAISE EXCEPTION 'organization privacy visibility installation is immutable' USING ERRCODE='23514';
END;
$installation$;
CREATE TRIGGER organization_privacy_export_visibility_installation_guard
BEFORE UPDATE OR DELETE OR TRUNCATE ON organization.privacy_export_visibility_installation
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_privacy_export_visibility_installation();
CREATE FUNCTION organization.guard_privacy_export_visibility() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $counter$
BEGIN
 IF TG_OP='INSERT' THEN
  IF NEW.privacy_export_visibility=1 AND EXISTS (
   SELECT 1 FROM organization.privacy_export_visibility_installation WHERE singleton AND baseline=1
  ) THEN
   RETURN NEW;
  END IF;
 ELSIF TG_OP='UPDATE' AND pg_trigger_depth()>1 AND NEW.tenant_id=OLD.tenant_id THEN
  IF OLD.privacy_export_visibility=9223372036854775807 THEN
   RAISE EXCEPTION 'organization privacy visibility exhausted' USING ERRCODE='22003';
  END IF;
  IF NEW.privacy_export_visibility=OLD.privacy_export_visibility+1 THEN
   RETURN NEW;
  END IF;
 END IF;
 RAISE EXCEPTION 'organization privacy visibility is native-transition owned' USING ERRCODE='23514';
END;
$counter$;
CREATE TRIGGER organization_privacy_export_visibility_counter_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.tenant_locks
FOR EACH ROW EXECUTE FUNCTION organization.guard_privacy_export_visibility();
CREATE TRIGGER organization_privacy_export_visibility_truncate_guard
BEFORE TRUNCATE ON organization.tenant_locks
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_privacy_export_visibility();
CREATE FUNCTION organization.advance_privacy_export_visibility() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $visibility$
DECLARE
 selected_tenant text;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
   RAISE EXCEPTION 'organization native identity cannot change tenant' USING ERRCODE='23514';
  END IF;
  IF TG_TABLE_NAME='organizations' THEN
   IF ROW(NEW.organization_id,NEW.name,NEW.slug,NEW.state) IS NOT DISTINCT FROM
      ROW(OLD.organization_id,OLD.name,OLD.slug,OLD.state) THEN
    RETURN NULL;
   END IF;
  ELSE
   IF ROW(NEW.organization_id,NEW.user_id,NEW.role,NEW.state) IS NOT DISTINCT FROM
      ROW(OLD.organization_id,OLD.user_id,OLD.role,OLD.state) THEN
    RETURN NULL;
   END IF;
  END IF;
 END IF;
 IF TG_OP='DELETE' THEN
  selected_tenant := OLD.tenant_id;
 ELSE
  selected_tenant := NEW.tenant_id;
 END IF;
 IF NOT EXISTS (SELECT 1 FROM organization.privacy_export_visibility_installation WHERE singleton AND baseline=1) THEN
  RAISE EXCEPTION 'organization privacy visibility installation is unavailable' USING ERRCODE='23514';
 END IF;
 -- Native writers already own this row. NOWAIT also prevents an unsupported
 -- reverse-order writer from waiting while holding a native data row.
 PERFORM tenant_id FROM organization.tenant_locks WHERE tenant_id=selected_tenant FOR UPDATE NOWAIT;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'organization privacy visibility tenant is untracked' USING ERRCODE='23514';
 END IF;
 UPDATE organization.tenant_locks SET privacy_export_visibility=privacy_export_visibility+1 WHERE tenant_id=selected_tenant;
 RETURN NULL;
END;
$visibility$;
CREATE TRIGGER organization_privacy_export_visibility_organization
AFTER INSERT OR UPDATE OR DELETE ON organization.organizations
FOR EACH ROW EXECUTE FUNCTION organization.advance_privacy_export_visibility();
CREATE TRIGGER organization_privacy_export_visibility_membership
AFTER INSERT OR UPDATE OR DELETE ON organization.memberships
FOR EACH ROW EXECUTE FUNCTION organization.advance_privacy_export_visibility();
CREATE TRIGGER organization_privacy_export_visibility_organization_truncate_guard
BEFORE TRUNCATE ON organization.organizations
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_privacy_export_visibility_installation();
CREATE TRIGGER organization_privacy_export_visibility_membership_truncate_guard
BEFORE TRUNCATE ON organization.memberships
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_privacy_export_visibility_installation();`
