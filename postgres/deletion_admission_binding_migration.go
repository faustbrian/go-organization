package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// DeletionAdmissionBindingMigrationSource adds the admission command binding
// each admitted deletion keeps, which the audit consumer needs to prove the
// admission's audit record is retained: the binding's policy, correlation and
// actor are digest inputs that no other organization table holds. Apply it
// after DeletionManifestMigrationSource and before admitting any deletion
// whose audit consumer closes; a deletion admitted without it keeps its audit
// consumer pending. It creates one new empty append-only table with its
// guards and scans and rewrites nothing.
type DeletionAdmissionBindingMigrationSource struct{ Version migrations.Version }

func (s DeletionAdmissionBindingMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "organization_deletion_admission_binding", migrations.TransactionModeDefault, deletionAdmissionBindingSchemaSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

const deletionAdmissionBindingSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE organization.deletion_admission_bindings (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 binding bytea NOT NULL CHECK(octet_length(binding) BETWEEN 1 AND 4096),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id) REFERENCES organization.deletion_cascades(tenant_id,cascade_id)
);
CREATE FUNCTION organization.guard_deletion_admission_binding() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $binding$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'organization deletion admission bindings are append-only' USING ERRCODE='23514',CONSTRAINT='organization_deletion_admission_binding_guard';
 END IF;
 RETURN NEW;
END;
$binding$;
CREATE TRIGGER organization_deletion_admission_binding_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.deletion_admission_bindings
FOR EACH ROW EXECUTE FUNCTION organization.guard_deletion_admission_binding();
CREATE TRIGGER organization_deletion_admission_binding_truncate_guard
BEFORE TRUNCATE ON organization.deletion_admission_bindings
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_deletion_admission_binding();`
