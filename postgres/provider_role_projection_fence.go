package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// AdvanceProviderRoleProjection advances only this repository's configured
// tenant/organization transport to at least the current active owner's policy
// epoch. It requires healthy PostgreSQL epoch maintenance and reads uncached
// owner authority without selecting a member. The caller cannot supply a store
// or epoch. It owns no transaction, mutates no PostgreSQL state and retries no
// failed confirmation; the selected store receives the existing projection
// budget within the repository and caller deadlines.
//
// Success returns the original observation, never the store's floor or renewed
// freshness. The consumer must fence it through RequireCredentialAuthority in
// its own Work and enforce its command, authentication and permission policy.
// This method grants none of those. A failed, canceled, insufficient or stale
// confirmation returns zero authority, even if the transport already advanced.
func (r *Repository) AdvanceProviderRoleProjection(ctx context.Context, tenant identity.TenantID, org organization.ID) (organization.CredentialAuthorityObservation, error) {
	zero := organization.CredentialAuthorityObservation{}
	query := organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: org}
	if r == nil || r.pool == nil || ctx == nil || query.Validate() != nil {
		return zero, organization.ErrInvalidInput
	}
	if r.roleProjection == nil || r.roleProjection.Store == nil {
		return zero, organization.ErrUnavailable
	}
	if tenant != r.roleProjection.TenantID || org != r.roleProjection.OrganizationID {
		return zero, organization.ErrForbidden
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return zero, err
	}
	if !r.providerRoleProjectionAvailable(bounded) {
		if err := bounded.Err(); err != nil {
			return zero, err
		}
		return zero, organization.ErrUnavailable
	}
	observed, err := r.ObserveCredentialAuthority(bounded, query)
	if err != nil {
		return zero, err
	}

	transport, stop := context.WithTimeout(bounded, providerRoleProjectionBudget)
	defer stop()
	floor, err := r.roleProjection.Store.Advance(transport, observed.Version)
	if contextErr := transport.Err(); contextErr != nil {
		return zero, contextErr
	}
	if err != nil || floor < observed.Version {
		return zero, organization.ErrUnavailable
	}
	if err := observed.Validate(query, time.Now().UTC()); err != nil {
		return zero, err
	}
	return observed, nil
}
