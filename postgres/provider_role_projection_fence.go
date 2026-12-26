package postgres

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// WithProviderRoleProjectionFrom returns a detached receiver copy selecting only
// configured's scoped projection transport, envelope and key. Its own primary
// pool, read limits and authority options remain unchanged; the source's pool
// and operational state are irrelevant. The copy selects provider role grants
// without changing either original repository.
//
// Both repositories retain caller-owned dependencies. Configuration is copied
// by value; Store and Envelope remain the same concurrency-safe borrowed
// dependencies. Selection performs no database or transport IO and requires a
// valid receiver and a source configured with a genuine projection selection.
func (r *Repository) WithProviderRoleProjectionFrom(configured *Repository) (*Repository, error) {
	if r == nil || r.pool == nil || r.pool.Raw() == nil || r.directory == nil || r.maximum <= 0 || r.maximum > 5*time.Second ||
		configured == nil || configured.roleProjection == nil {
		return nil, organization.ErrInvalidInput
	}
	projection := *configured.roleProjection
	if !scope(string(projection.TenantID)) || !scope(string(projection.OrganizationID)) || projection.Store == nil || projection.Envelope == nil ||
		projection.KeyReference == "" || len(projection.KeyReference) > 128 || strings.TrimSpace(projection.KeyReference) != projection.KeyReference {
		return nil, organization.ErrInvalidInput
	}
	selected := *r
	selected.providerRoleGrants = true
	selected.roleProjection = &projection
	return &selected, nil
}

// ProviderRoleProjectionDigest returns the nonzero deployment/cache identity
// supplied by this repository's exact scoped Store. The store must opt in by
// implementing LifecycleProjectionDigest() ([32]byte, error), which must return
// immutable configuration without IO. Reader-only stores need not implement it
// and retain their existing read behavior.
//
// This method performs no SQL or projection transport IO and accepts no caller-
// supplied identity. The digest binds lifecycle acknowledgements to the selected
// cache; it grants no authority. Invalid scopes, absent participation, zero
// identities and store failures return a zero digest and an error.
func (r *Repository) ProviderRoleProjectionDigest(tenant identity.TenantID, org organization.ID) ([32]byte, error) {
	zero := [32]byte{}
	query := organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: org}
	if r == nil || r.pool == nil || query.Validate() != nil {
		return zero, organization.ErrInvalidInput
	}
	if r.roleProjection == nil || r.roleProjection.Store == nil {
		return zero, organization.ErrUnavailable
	}
	if tenant != r.roleProjection.TenantID || org != r.roleProjection.OrganizationID {
		return zero, organization.ErrForbidden
	}
	store, ok := r.roleProjection.Store.(interface {
		LifecycleProjectionDigest() ([32]byte, error)
	})
	if !ok {
		return zero, organization.ErrUnavailable
	}
	digest, err := store.LifecycleProjectionDigest()
	if err != nil || digest == zero {
		return zero, organization.ErrUnavailable
	}
	return digest, nil
}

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
	if err := observed.Validate(query, r.now()); err != nil {
		return zero, err
	}
	return observed, nil
}

// AdvanceProviderRoleProjectionForDeletion is the deletion path of
// AdvanceProviderRoleProjection. Deletion archives the organization, which
// the owner-authority read refuses; this path admits only that frozen state:
// an archived organization with exactly this cascade generation pending and
// unclosed. For the projection's own organization it advances the store to
// the archived version and returns it; for any other organization the
// projection holds nothing and it reports not applicable without IO on the
// store. It grants no authority.
func (r *Repository) AdvanceProviderRoleProjectionForDeletion(ctx context.Context, tenant identity.TenantID, org organization.ID, cascade organization.CascadeID, generation uint64) (version uint64, applicable bool, err error) {
	query := organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: org}
	if r == nil || r.pool == nil || ctx == nil || query.Validate() != nil || generation == 0 {
		return 0, false, organization.ErrInvalidInput
	}
	if _, err := organization.ParseCascadeID(string(cascade)); err != nil {
		return 0, false, organization.ErrInvalidInput
	}
	if r.roleProjection == nil || r.roleProjection.Store == nil {
		return 0, false, organization.ErrUnavailable
	}
	if tenant != r.roleProjection.TenantID || org != r.roleProjection.OrganizationID {
		return 0, false, nil
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	if !r.providerRoleProjectionAvailable(bounded) {
		if err := bounded.Err(); err != nil {
			return 0, false, err
		}
		return 0, false, organization.ErrUnavailable
	}
	var raw string
	err = r.pool.Raw().QueryRow(bounded, `SELECT o.version::text FROM organization.organizations o JOIN organization.deletion_cascades d USING(tenant_id,organization_id)
WHERE o.tenant_id=$1 AND o.organization_id=$2 AND o.state='archived' AND d.cascade_id=$3 AND d.generation=$4::numeric AND d.status=5
 AND NOT EXISTS(SELECT 1 FROM organization.deletion_closures c WHERE c.tenant_id=o.tenant_id AND c.organization_id=o.organization_id)`,
		string(tenant), string(org), string(cascade), strconv.FormatUint(generation, 10)).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, organization.ErrConflict
	}
	if err != nil {
		return 0, false, storageError(bounded, err)
	}
	if version, err = positive(raw); err != nil {
		return 0, false, err
	}
	transport, stop := context.WithTimeout(bounded, providerRoleProjectionBudget)
	defer stop()
	floor, err := r.roleProjection.Store.Advance(transport, version)
	if contextErr := transport.Err(); contextErr != nil {
		return 0, false, contextErr
	}
	if err != nil || floor < version {
		return 0, false, organization.ErrUnavailable
	}
	return version, true, nil
}
