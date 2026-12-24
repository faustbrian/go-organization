package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// DeletionCascadeMigrationSource adds organization.deletion_cascades, the
// durable deletion-pending state of an admitted organization deletion. Apply
// it after OrganizationHoldMigrationSource and before selecting deletion
// admission. It creates one new empty table with its guards in the same
// step, scans and rewrites nothing, and its SQL does not depend on any other
// optional selection. Admission writes a row once; the row is append-only
// until terminal closure exists, and TRUNCATE is refused.
type DeletionCascadeMigrationSource struct{ Version migrations.Version }

func (s DeletionCascadeMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "organization_deletion_cascades", migrations.TransactionModeDefault, deletionCascadeSchemaSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

const deletionCascadeSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE organization.deletion_cascades (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 generation identity.version NOT NULL,
 plan_digest bytea NOT NULL CHECK(octet_length(plan_digest)=32),
 organization_version identity.version NOT NULL,
 hold_version identity.version NOT NULL,
 status smallint NOT NULL CHECK(status=5),
 command_id text COLLATE "C" NOT NULL CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'),
 admitted_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,organization_id),
 UNIQUE(tenant_id,cascade_id),
 FOREIGN KEY(tenant_id,organization_id) REFERENCES organization.organizations(tenant_id,organization_id)
);
CREATE FUNCTION organization.guard_deletion_cascade() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $cascade$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'organization deletion cascade is append-only' USING ERRCODE='23514',CONSTRAINT='organization_deletion_cascade_guard';
 END IF;
 RETURN NEW;
END;
$cascade$;
CREATE TRIGGER organization_deletion_cascade_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.deletion_cascades
FOR EACH ROW EXECUTE FUNCTION organization.guard_deletion_cascade();
CREATE TRIGGER organization_deletion_cascade_truncate_guard
BEFORE TRUNCATE ON organization.deletion_cascades
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_deletion_cascade();`
