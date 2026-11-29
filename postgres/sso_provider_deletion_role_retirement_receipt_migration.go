package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDeletionRoleRetirementReceiptMigrationSource adds optional immutable
// per-command batch evidence after SSOProviderDeletionRoleRetirementMigrationSource.
// Apply and commit this forward-only expansion before enabling WithReceipt.
// Old retirement calls remain usable and do not invent historical receipts.
// Reverting application code must retain this table; no backfill is performed.
type SSOProviderDeletionRoleRetirementReceiptMigrationSource struct {
	// Version is a caller-allocated history entry after retirement storage.
	Version migrations.Version
}

// Load returns a detached, bounded-lock expansion. It creates only a new empty
// table and its guards; it neither scans nor rewrites historical links.
func (s SSOProviderDeletionRoleRetirementReceiptMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "organization_provider_role_retirement_receipts", migrations.TransactionModeDefault, ssoProviderRoleRetirementReceiptSchemaSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

const ssoProviderRoleRetirementReceiptSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE organization.provider_role_retirement_receipts (
 tenant_id identity.directory_id NOT NULL,
 command_id bytea NOT NULL CHECK(octet_length(command_id)=16 AND command_id<>decode(repeat('00',16),'hex')),
 organization_id identity.directory_id NOT NULL,
 provider_id identity.directory_id NOT NULL,
 cascade_id bytea NOT NULL CHECK(octet_length(cascade_id)=16 AND cascade_id<>decode(repeat('00',16),'hex')),
 cascade_generation identity.version NOT NULL,
 source_generation identity.version NOT NULL,
 mapping_version identity.version NOT NULL,
 expected_revision numeric(20,0) NOT NULL CHECK(expected_revision>=0 AND expected_revision<18446744073709551615),
 resulting_revision identity.version NOT NULL CHECK(resulting_revision=expected_revision+1),
 retired_count smallint NOT NULL CHECK(retired_count>=0 AND retired_count<=64),
 exhausted boolean NOT NULL CHECK(exhausted=(retired_count<64)),
 PRIMARY KEY(tenant_id,command_id),
 UNIQUE(tenant_id,organization_id,provider_id,resulting_revision)
);
CREATE FUNCTION organization.guard_provider_role_retirement_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog AS $receipt$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'provider role retirement batch evidence is append-only' USING ERRCODE='23514';
 END IF;
 PERFORM 1 FROM organization.provider_role_retirements
 WHERE tenant_id=NEW.tenant_id AND organization_id=NEW.organization_id AND provider_id=NEW.provider_id
 AND cascade_id=NEW.cascade_id AND cascade_generation=NEW.cascade_generation
 AND source_generation=NEW.source_generation AND mapping_version=NEW.mapping_version
 AND revision=NEW.resulting_revision AND exhausted=NEW.exhausted FOR SHARE;
 IF NOT FOUND THEN
  RAISE EXCEPTION 'provider role retirement batch evidence differs from checkpoint' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$receipt$;
CREATE TRIGGER organization_provider_role_retirement_receipt_guard
BEFORE INSERT OR UPDATE OR DELETE ON organization.provider_role_retirement_receipts
FOR EACH ROW EXECUTE FUNCTION organization.guard_provider_role_retirement_receipt();
CREATE TRIGGER organization_provider_role_retirement_receipt_truncate_guard
BEFORE TRUNCATE ON organization.provider_role_retirement_receipts
FOR EACH STATEMENT EXECUTE FUNCTION organization.guard_provider_role_retirement_receipt();`
