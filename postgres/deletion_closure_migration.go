package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// DeletionClosureMigrationSource adds the generation-bound closure of an
// admitted organization deletion. Apply it after DeletionCascadeMigrationSource.
// It creates two new empty append-only tables, each with its guards in the
// same step, and one guard on organization.organizations: the row becomes
// 'deleted' only while its legal hold is Unheld and a deleted closure row for
// its pending cascade exists, and a deleted row never changes state again. It
// scans and rewrites nothing, and its SQL depends on no other optional
// selection, so its checksum is the same in every apply order.
type DeletionClosureMigrationSource struct{ Version migrations.Version }

func (s DeletionClosureMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "organization_deletion_closure", migrations.TransactionModeDefault, deletionClosureSchemaSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

const deletionClosureSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE organization.deletion_acknowledgements (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL CHECK(char_length(consumer_id) BETWEEN 1 AND 128 AND consumer_id !~ '[[:cntrl:][:space:]]'),
 contract_version integer NOT NULL CHECK(contract_version>=1),
 checkpoint numeric NOT NULL CHECK(checkpoint>=0 AND checkpoint<=18446744073709551615 AND scale(checkpoint)=0),
 event_profile text COLLATE "C" NOT NULL CHECK(char_length(event_profile) BETWEEN 1 AND 128 AND event_profile !~ '[[:cntrl:][:space:]]'),
 event_id text COLLATE "C" NOT NULL CHECK(char_length(event_id) BETWEEN 1 AND 128 AND event_id !~ '[[:cntrl:][:space:]]'),
 event_schema_major smallint NOT NULL CHECK(event_schema_major>=1),
 event_schema_minor smallint NOT NULL CHECK(event_schema_minor>=0),
 mutation_version numeric NOT NULL CHECK(mutation_version>=0 AND mutation_version<=18446744073709551615 AND scale(mutation_version)=0),
 status text COLLATE "C" NOT NULL CHECK(status IN('applied','not-applicable','pending','limited','outcome-unknown')),
 limitation_code text COLLATE "C" CHECK(limitation_code IN('unsupported-event-schema','version-gap','conflicting-duplicate','dependency-unavailable','external-operation-unsupported','outcome-unknown')),
 occurred_at timestamptz NOT NULL,
 evidence_key_version integer NOT NULL CHECK(evidence_key_version>=1),
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 acknowledged_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,organization_id,cascade_id,generation,consumer_id,digest),
 FOREIGN KEY(tenant_id,cascade_id) REFERENCES organization.deletion_cascades(tenant_id,cascade_id)
);
CREATE TABLE organization.deletion_closures (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 status smallint NOT NULL CHECK(status IN(6,7,8)),
 organization_version identity.version NOT NULL,
 hold_version identity.version NOT NULL,
 command_id text COLLATE "C" NOT NULL CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'),
 closed_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,organization_id),
 UNIQUE(tenant_id,cascade_id),
 FOREIGN KEY(tenant_id,cascade_id) REFERENCES organization.deletion_cascades(tenant_id,cascade_id)
);
CREATE FUNCTION organization.guard_deletion_closure() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $closure$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'organization deletion closure is append-only' USING ERRCODE='23514',CONSTRAINT='organization_deletion_closure_guard';
 END IF;
 RETURN NEW;
END;
$closure$;
CREATE TRIGGER organization_deletion_acknowledgement_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.deletion_acknowledgements
FOR EACH ROW EXECUTE FUNCTION organization.guard_deletion_closure();
CREATE TRIGGER organization_deletion_acknowledgement_truncate_guard
BEFORE TRUNCATE ON organization.deletion_acknowledgements
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_deletion_closure();
CREATE TRIGGER organization_deletion_closure_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.deletion_closures
FOR EACH ROW EXECUTE FUNCTION organization.guard_deletion_closure();
CREATE TRIGGER organization_deletion_closure_truncate_guard
BEFORE TRUNCATE ON organization.deletion_closures
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_deletion_closure();
CREATE FUNCTION organization.guard_deletion_acknowledgement() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $acknowledgement$
BEGIN
 -- Closure updates the organization row under FOR UPDATE. Waiting for that
 -- row here, then reading the closure in a new statement, serializes every
 -- acknowledgement with the closure: none commits beside a closure that did
 -- not count it.
 -- A consumer clock may not run ahead: a future-dated acknowledgement would
 -- outrank every later one.
 IF NEW.occurred_at > clock_timestamp() + interval '5 minutes' THEN
  RAISE EXCEPTION 'organization deletion acknowledgement is future-dated' USING ERRCODE='23514',CONSTRAINT='organization_deletion_acknowledgement_future';
 END IF;
 PERFORM 1 FROM organization.organizations WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id FOR SHARE;
 IF EXISTS(SELECT 1 FROM organization.deletion_closures WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id) THEN
  RAISE EXCEPTION 'organization deletion is closed' USING ERRCODE='23514',CONSTRAINT='organization_deletion_acknowledgement_closed';
 END IF;
 RETURN NEW;
END;
$acknowledgement$;
CREATE TRIGGER organization_deletion_acknowledgement_closed
BEFORE INSERT ON organization.deletion_acknowledgements
FOR EACH ROW EXECUTE FUNCTION organization.guard_deletion_acknowledgement();
CREATE FUNCTION organization.guard_deleted_organization() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $deleted$
BEGIN
 -- A tombstone is final: no insert creates one, and nothing updates or
 -- deletes one, its name and slug included.
 IF TG_OP='INSERT' THEN
  IF NEW.state='deleted' THEN
   RAISE EXCEPTION 'organization deletion requires an unheld closed cascade' USING ERRCODE='23514',CONSTRAINT='organization_deleted_guard';
  END IF;
  RETURN NEW;
 END IF;
 IF OLD.state='deleted' THEN
  RAISE EXCEPTION 'a deleted organization is final' USING ERRCODE='23514',CONSTRAINT='organization_deleted_guard';
 END IF;
 IF TG_OP='DELETE' THEN
  RETURN OLD;
 END IF;
 IF NEW.state='deleted' THEN
  IF NEW.deletion_legal_hold IS DISTINCT FROM false OR NOT EXISTS(
   SELECT 1 FROM organization.deletion_cascades d JOIN organization.deletion_closures c
    ON c.tenant_id=d.tenant_id AND c.cascade_id=d.cascade_id AND c.organization_id=d.organization_id AND c.generation=d.generation
   WHERE d.tenant_id=NEW.tenant_id AND d.organization_id=NEW.organization_id AND c.status IN(7,8)) THEN
   RAISE EXCEPTION 'organization deletion requires an unheld closed cascade' USING ERRCODE='23514',CONSTRAINT='organization_deleted_guard';
  END IF;
 END IF;
 RETURN NEW;
END;
$deleted$;
CREATE TRIGGER organization_deleted_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.organizations
FOR EACH ROW EXECUTE FUNCTION organization.guard_deleted_organization();`
