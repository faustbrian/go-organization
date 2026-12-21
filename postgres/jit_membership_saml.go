package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ApplySAMLProviderJITMembership adds an ordinary member only for Identity's
// actual SP-initiated SAML creation receipt in this original registered callback.
// It reuses ProviderJITMembership's bound owner/target/capacity intent and the
// existing membership writer; it cannot select an existing user or consume an
// OIDC, OAuth2 or IdP-confirmation creation receipt. Invoke after identity creation
// and before session organization fences, propagating every error to the sole
// coordinator. It creates no transaction, journal, authentication or session.
func (r *Repository) ApplySAMLProviderJITMembership(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, prepared ProviderJITMembership) error {
	return r.applyProviderJITMembership(ctx, w, owner, command, prepared, kernel.Work.SSOSAMLJITUser)
}
