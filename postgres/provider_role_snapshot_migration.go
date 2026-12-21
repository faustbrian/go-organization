package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// ProviderRoleSnapshotMigrationSource optionally expands provider grant rows
// after ProviderRoleGrantMigrationSource. Commit Version's metadata-only change
// before the separately committed ValidationVersion, and install both before
// selecting the snapshot writer. Existing rows/writers retain issuer evidence;
// no backfill or timestamp substitution occurs. Both steps are forward-only.
type ProviderRoleSnapshotMigrationSource struct {
	Version           migrations.Version
	ValidationVersion migrations.Version
}

// Load returns expansion and later validation without I/O. Both migration IDs
// must be positive signed-64-bit values with expansion strictly before validation.
func (s ProviderRoleSnapshotMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version >= s.ValidationVersion || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expand, err := migrations.NewMigration(s.Version, "organization_provider_role_snapshot", migrations.TransactionModeDefault, providerRoleSnapshotExpandSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	validate, err := migrations.NewMigration(s.ValidationVersion, "organization_provider_role_snapshot_validation", migrations.TransactionModeDefault, providerRoleSnapshotValidateSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{expand, validate}, nil
}

const providerRoleSnapshotExpandSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE organization.provider_role_grants
 ADD COLUMN evidence_kind text NOT NULL DEFAULT 'issuer-assertion',
 ADD COLUMN snapshot_contract_id identity.directory_id,
 ADD COLUMN snapshot_policy_version identity.version,
 ADD COLUMN snapshot_at timestamptz,
 ALTER COLUMN assertion_issued_at DROP NOT NULL,
 ADD CONSTRAINT organization_provider_role_evidence_shape CHECK (
  (evidence_kind='issuer-assertion' AND assertion_issued_at IS NOT NULL
   AND snapshot_contract_id IS NULL AND snapshot_policy_version IS NULL AND snapshot_at IS NULL)
  OR
  (evidence_kind='oauth2-provider-role-snapshot' AND assertion_issued_at IS NULL
   AND snapshot_contract_id IS NOT NULL AND snapshot_policy_version IS NOT NULL
   AND snapshot_at IS NOT NULL AND isfinite(snapshot_at)
   AND snapshot_at>'1970-01-01 00:00:00+00'::timestamptz
   AND snapshot_at<='9999-12-31 23:59:59+00'::timestamptz
   AND date_trunc('second',snapshot_at)=snapshot_at)
 ) NOT VALID;`

const providerRoleSnapshotValidateSQL = `SET LOCAL lock_timeout='2s';
ALTER TABLE organization.provider_role_grants
 VALIDATE CONSTRAINT organization_provider_role_evidence_shape;`
