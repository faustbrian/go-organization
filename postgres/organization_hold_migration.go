package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// OrganizationHoldMigrationSource appends nullable authority fields, then
// validates their shape separately. The version column is plain numeric with
// the identity.version bounds in the shape constraint: adding a column of a
// constrained domain type would rewrite the table. Install after organization lifecycle schema
// and before selecting the hold API. Unknown legacy rows are never backfilled.
// No defaults, table rewrite, downgrade, competing journal or side store.
type OrganizationHoldMigrationSource struct{ AddVersion, ValidateVersion migrations.Version }

func (s OrganizationHoldMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.AddVersion == 0 || s.ValidateVersion <= s.AddVersion || s.ValidateVersion > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	add, err := migrations.NewMigration(s.AddVersion, "organization_legal_hold_authority", migrations.TransactionModeDefault, organizationHoldAddSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidateVersion, "organization_legal_hold_authority_validate", migrations.TransactionModeDefault, organizationHoldValidateSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{add, validate}, nil
}

const organizationHoldAddSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE organization.organizations
 ADD COLUMN deletion_legal_hold boolean,
 ADD COLUMN deletion_legal_hold_version numeric,
 ADD CONSTRAINT organization_legal_hold_shape CHECK (
  (deletion_legal_hold IS NULL AND deletion_legal_hold_version IS NULL) OR
  (deletion_legal_hold IS NOT NULL AND deletion_legal_hold_version >= 1 AND deletion_legal_hold_version <= 18446744073709551615 AND scale(deletion_legal_hold_version) = 0)
 ) NOT VALID;
CREATE FUNCTION organization.guard_legal_hold_authority() RETURNS trigger LANGUAGE plpgsql AS $guard$
BEGIN
 IF TG_OP='TRUNCATE' THEN
  RAISE EXCEPTION 'organization hold authority denies bulk erasure' USING ERRCODE='23514',CONSTRAINT='organization_legal_hold_guard';
 END IF;
 IF TG_OP='INSERT' THEN
  IF NEW.deletion_legal_hold IS NOT NULL OR NEW.deletion_legal_hold_version IS NOT NULL THEN
   RAISE EXCEPTION 'organization hold initialization is explicit' USING ERRCODE='23514',CONSTRAINT='organization_legal_hold_guard';
  END IF;
  RETURN NEW;
 END IF;
 IF TG_OP='DELETE' THEN
  IF OLD.deletion_legal_hold IS DISTINCT FROM false THEN
   RAISE EXCEPTION 'organization hold authority denies erasure' USING ERRCODE='23514',CONSTRAINT='organization_legal_hold_guard';
  END IF;
  RETURN OLD;
 END IF;
 IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.organization_id IS DISTINCT FROM OLD.organization_id THEN
  RAISE EXCEPTION 'organization hold identity is immutable' USING ERRCODE='23514',CONSTRAINT='organization_legal_hold_guard';
 END IF;
 IF NEW.deletion_legal_hold IS DISTINCT FROM OLD.deletion_legal_hold
  OR NEW.deletion_legal_hold_version IS DISTINCT FROM OLD.deletion_legal_hold_version THEN
  IF NEW.deletion_legal_hold IS NULL OR NEW.deletion_legal_hold_version IS NULL OR NEW.version<>OLD.version+1 THEN
   RAISE EXCEPTION 'organization hold requires coupled authority successor' USING ERRCODE='23514',CONSTRAINT='organization_legal_hold_guard';
  END IF;
  IF OLD.deletion_legal_hold IS NULL THEN
   IF OLD.deletion_legal_hold_version IS NOT NULL OR NEW.deletion_legal_hold_version<>1 THEN
    RAISE EXCEPTION 'organization hold initialization is explicit' USING ERRCODE='23514',CONSTRAINT='organization_legal_hold_guard';
   END IF;
  ELSIF NEW.deletion_legal_hold IS NOT DISTINCT FROM OLD.deletion_legal_hold
    OR NEW.deletion_legal_hold_version<>OLD.deletion_legal_hold_version+1 THEN
   RAISE EXCEPTION 'organization hold requires exact monotonic transition' USING ERRCODE='23514',CONSTRAINT='organization_legal_hold_guard';
  END IF;
 END IF;
 RETURN NEW;
END;
$guard$;
CREATE TRIGGER organization_legal_hold_guard BEFORE INSERT OR UPDATE OR DELETE ON organization.organizations
 FOR EACH ROW EXECUTE FUNCTION organization.guard_legal_hold_authority();
CREATE TRIGGER organization_legal_hold_truncate_guard BEFORE TRUNCATE ON organization.organizations
 FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_legal_hold_authority();`

const organizationHoldValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE organization.organizations VALIDATE CONSTRAINT organization_legal_hold_shape;`
