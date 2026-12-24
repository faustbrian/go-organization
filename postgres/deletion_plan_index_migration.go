package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// DeletionPlanIndexMigrationSource adds organization.deletion_plans, the
// append-only index of acknowledged retained deletion plans. Retain writes a
// row once its request-key mapping is acknowledged, and Admit locates the
// plan there by organization, version and digest. Apply both steps before
// selecting Retain or Admit.
//
// Version creates one new empty table with its guards in the same step,
// scans and rewrites nothing, and its SQL does not depend on any other
// optional selection, so its checksum is the same in every apply order.
// Rows are never updated or deleted, and TRUNCATE is refused.
//
// LookupVersion builds organization_deletion_plan_lookup, the unique
// (tenant, organization, organization version, plan digest) index Admit
// reads, concurrently and outside a transaction. It enforces that a cited
// digest names at most one plan. A failed concurrent build must be dropped
// and rebuilt explicitly; NewDeletionPlanService refuses an absent or
// invalid index.
type DeletionPlanIndexMigrationSource struct {
	// Version identifies the table and guard step.
	Version migrations.Version
	// LookupVersion identifies the concurrent unique lookup-index build.
	LookupVersion migrations.Version
}

func (s DeletionPlanIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= s.LookupVersion || s.LookupVersion > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	table, err := migrations.NewMigration(s.Version, "organization_deletion_plans", migrations.TransactionModeDefault, deletionPlanIndexSchemaSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	lookup, err := migrations.NewMigration(s.LookupVersion, "organization_deletion_plan_lookup", migrations.TransactionModeNone, deletionPlanLookupIndexSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{table, lookup}, nil
}

const deletionPlanLookupIndexSQL = `CREATE UNIQUE INDEX CONCURRENTLY organization_deletion_plan_lookup
ON organization.deletion_plans(tenant_id,organization_id,organization_version,plan_digest);`

const deletionPlanIndexSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE organization.deletion_plans (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$' AND cascade_id<>'AAAAAAAAAAAAAAAAAAAAAA'),
 generation identity.version NOT NULL,
 organization_version identity.version NOT NULL,
 profile_version identity.version NOT NULL,
 archived_at timestamptz NOT NULL,
 consumer_manifest_version text COLLATE "C" NOT NULL CHECK(char_length(consumer_manifest_version) BETWEEN 1 AND 128 AND consumer_manifest_version !~ '[[:cntrl:][:space:]]'),
 plan_digest bytea NOT NULL CHECK(octet_length(plan_digest)=32),
 actor_id identity.directory_id NOT NULL,
 command_id text COLLATE "C" NOT NULL CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'),
 retained_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,organization_id,cascade_id,generation),
 UNIQUE(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,organization_id) REFERENCES organization.organizations(tenant_id,organization_id)
);
CREATE FUNCTION organization.guard_deletion_plan() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $plan$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'organization deletion plan index is append-only' USING ERRCODE='23514',CONSTRAINT='organization_deletion_plan_guard';
 END IF;
 RETURN NEW;
END;
$plan$;
CREATE TRIGGER organization_deletion_plan_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.deletion_plans
FOR EACH ROW EXECUTE FUNCTION organization.guard_deletion_plan();
CREATE TRIGGER organization_deletion_plan_truncate_guard
BEFORE TRUNCATE ON organization.deletion_plans
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_deletion_plan();`
