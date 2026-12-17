package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// ManagedSCIMReconcileWithdrawalEffectMigrationSource expands the existing
// command-effect scope before enabling membership-only reconciliation. Install
// after ManagedSCIMMembershipPatchSuccessorMigrationSource in a schema-first
// rollout. This bounded metadata-only expansion preserves installed rows and
// existing writers; it performs no backfill or validation scan. Reverting the
// caller leaves recorded effects intact; the expansion is forward-only.
type ManagedSCIMReconcileWithdrawalEffectMigrationSource struct{ Version uint64 }

func (s ManagedSCIMReconcileWithdrawalEffectMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > math.MaxInt64 {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(migrations.Version(s.Version), "organization_scim_reconcile_withdrawal_effect", migrations.TransactionModeDefault, managedSCIMReconcileWithdrawalEffectSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

const managedSCIMReconcileWithdrawalEffectSQL = `SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';
ALTER TABLE organization.command_effects
 DROP CONSTRAINT organization_directory_successor_scope,
 ADD CONSTRAINT organization_directory_successor_scope CHECK (
  (directory_org_before IS NULL AND directory_org_after IS NULL AND directory_credential_version IS NULL)
  OR (operation IN ('identity.sso.directory-sync.apply-user-admission','identity.sso.directory-sync.apply-user-deprovision','identity.sso.directory-sync.apply-child','identity.scim.user-delete','identity.scim.user-replace','identity.scim.user-patch','identity.scim.connection-reconcile.withdraw-membership')
      AND directory_org_before IS NOT NULL AND directory_org_after IS NOT NULL AND directory_credential_version IS NOT NULL
      AND directory_org_after IN (directory_org_before,directory_org_before+1))
 ) NOT VALID;`
