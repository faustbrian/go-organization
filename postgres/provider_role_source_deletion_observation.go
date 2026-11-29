package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// HasSSOProviderDeletion reports whether the committed organization projection
// contains a permanent deletion tombstone for the exact provider. Install
// ProviderRoleSourceDeletionMigrationSource before selecting this read.
//
// This uncached primary lookup is a denial signal, not permission: false also
// includes an absent or ordinarily disabled source. Do not treat an error as
// absence or cache a negative result. For a protected mutation, first capture
// the current organization credential authority, then check deletion, and
// require that original authority inside Work. Deletion advances its version
// in the same transaction as the tombstone.
func (r *Repository) HasSSOProviderDeletion(ctx context.Context, tenant identity.TenantID, org, provider organization.ID) (bool, error) {
	if r == nil || r.pool == nil || ctx == nil || !scopeID(string(tenant)) || !scopeID(string(org)) || !scopeID(string(provider)) {
		return false, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var deleted bool
	err := r.pool.Raw().QueryRow(ctx, hasSSOProviderDeletionSQL, string(tenant), string(org), string(provider)).Scan(&deleted)
	if err != nil {
		return false, storageError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return deleted, nil
}

const hasSSOProviderDeletionSQL = `SELECT EXISTS (
 SELECT FROM organization.provider_role_sources
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND deletion_cascade_id IS NOT NULL
)`
