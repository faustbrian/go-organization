package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// ManagedSCIMMembershipSuccessorMigrationSource expands the existing directory
// successor check for managed User DELETE effects. Assign a permanent unused
// version after DirectoryTeamRoleSuccessorMigrationSource and install before
// enabling the managed writer. The bounded metadata-only expansion retains all
// legacy rows and writers without scanning or backfilling history. Roll forward;
// disabling the writer preserves evidence and needs no destructive rollback.
type ManagedSCIMMembershipSuccessorMigrationSource struct{ Version uint64 }

// Load returns the single forward-only constraint expansion without storage IO.
func (s ManagedSCIMMembershipSuccessorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > math.MaxInt64 {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(migrations.Version(s.Version), "organization_managed_scim_membership_successor", migrations.TransactionModeDefault, managedSCIMMembershipSuccessorSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

const managedSCIMMembershipSuccessorSQL = `SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';
ALTER TABLE organization.command_effects
 DROP CONSTRAINT organization_directory_successor_scope,
 ADD CONSTRAINT organization_directory_successor_scope CHECK (
  (directory_org_before IS NULL AND directory_org_after IS NULL AND directory_credential_version IS NULL)
  OR (operation IN ('identity.sso.directory-sync.apply-user-admission','identity.sso.directory-sync.apply-user-deprovision','identity.sso.directory-sync.apply-child','identity.scim.user-delete')
      AND directory_org_before IS NOT NULL AND directory_org_after IS NOT NULL AND directory_credential_version IS NOT NULL
      AND directory_org_after IN (directory_org_before,directory_org_before+1))
 ) NOT VALID;`
