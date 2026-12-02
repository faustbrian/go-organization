package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

var _ organization.CredentialAuthorityReader = (*Repository)(nil)

// ObserveCredentialAuthority delegates to the owned uncached primary authority
// reader. These storage facts grant no authentication or permission.
func (r *Repository) ObserveCredentialAuthority(ctx context.Context, q organization.CredentialAuthorityQuery) (organization.CredentialAuthorityObservation, error) {
	return r.CredentialAuthority().ObserveCredentialAuthority(ctx, q)
}

// RequireCredentialAuthority delegates the exact observed organization/member
// fence to the owned authority repository in the invoking contributor's Work.
func (r *Repository) RequireCredentialAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, o organization.CredentialAuthorityObservation) error {
	return r.CredentialAuthority().RequireCredentialAuthority(ctx, w, owner, o)
}

// RequireProviderDeletionAuthority delegates the closed provider-delete v1
// owner's write-compatible organization fence in its existing Work.
func (r *Repository) RequireProviderDeletionAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, o organization.CredentialAuthorityObservation) error {
	return r.CredentialAuthority().RequireProviderDeletionAuthority(ctx, w, owner, command, o)
}
