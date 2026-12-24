package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// DeletionManifestMigrationSource adds the consumer manifest each admitted
// deletion freezes, and the privacy administrator's waivers of unsupported
// external deletes. Apply it after DeletionClosureMigrationSource and before
// admitting any deletion: admission writes the manifest. It creates two new
// empty append-only tables with their guards in the same step and scans and
// rewrites nothing.
type DeletionManifestMigrationSource struct{ Version migrations.Version }

func (s DeletionManifestMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "organization_deletion_manifest", migrations.TransactionModeDefault, deletionManifestSchemaSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

const deletionManifestSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE organization.deletion_cascade_consumers (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL CHECK(char_length(consumer_id) BETWEEN 1 AND 128 AND consumer_id !~ '[[:cntrl:][:space:]]'),
 contract_version integer NOT NULL CHECK(contract_version>=1),
 external boolean NOT NULL,
 PRIMARY KEY(tenant_id,cascade_id,generation,consumer_id),
 FOREIGN KEY(tenant_id,cascade_id) REFERENCES organization.deletion_cascades(tenant_id,cascade_id)
);
CREATE TABLE organization.deletion_waivers (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL,
 acknowledgement_digest bytea NOT NULL CHECK(octet_length(acknowledgement_digest)=32),
 actor_id identity.directory_id NOT NULL,
 purpose text COLLATE "C" NOT NULL CHECK(char_length(purpose) BETWEEN 1 AND 64 AND purpose ~ '^[a-z][a-z0-9-]*$'),
 command_id text COLLATE "C" NOT NULL CHECK(command_id ~ '^[A-Za-z0-9_-]{21}[AQgw]$'),
 waived_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES organization.deletion_cascade_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION organization.guard_deletion_manifest() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $manifest$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'organization deletion manifest and waivers are append-only' USING ERRCODE='23514',CONSTRAINT='organization_deletion_manifest_guard';
 END IF;
 IF TG_TABLE_NAME='deletion_waivers' THEN
  -- A waiver needs the consumer marked external and, serialized with Close
  -- on the organization row, an unclosed deletion.
  PERFORM 1 FROM organization.organizations WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id FOR SHARE;
  IF NOT EXISTS(SELECT 1 FROM organization.deletion_cascade_consumers WHERE tenant_id=NEW.tenant_id AND cascade_id=NEW.cascade_id AND generation=NEW.generation AND consumer_id=NEW.consumer_id AND external) THEN
   RAISE EXCEPTION 'only an external consumer can be waived' USING ERRCODE='23514',CONSTRAINT='organization_deletion_waiver_external';
  END IF;
  IF EXISTS(SELECT 1 FROM organization.deletion_closures WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id) THEN
   RAISE EXCEPTION 'organization deletion is closed' USING ERRCODE='23514',CONSTRAINT='organization_deletion_acknowledgement_closed';
  END IF;
 END IF;
 RETURN NEW;
END;
$manifest$;
CREATE TRIGGER organization_deletion_cascade_consumer_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.deletion_cascade_consumers
FOR EACH ROW EXECUTE FUNCTION organization.guard_deletion_manifest();
CREATE TRIGGER organization_deletion_cascade_consumer_truncate_guard
BEFORE TRUNCATE ON organization.deletion_cascade_consumers
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_deletion_manifest();
CREATE TRIGGER organization_deletion_waiver_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.deletion_waivers
FOR EACH ROW EXECUTE FUNCTION organization.guard_deletion_manifest();
CREATE TRIGGER organization_deletion_waiver_truncate_guard
BEFORE TRUNCATE ON organization.deletion_waivers
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_deletion_manifest();`
