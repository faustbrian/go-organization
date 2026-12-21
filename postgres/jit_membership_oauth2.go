package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// ApplyOAuth2ProviderJITMembership adds an ordinary member only for Identity's
// actual native OAuth2 creation receipt in this original registered callback.
// It reuses ProviderJITMembership's bound owner/target/capacity intent and the
// existing membership policy/write path; it cannot select an existing user or
// consume an OIDC creation receipt. Invoke after native identity creation and
// before session organization fences, propagating errors to the sole original
// coordinator. It creates no transaction, journal, authentication or session.
func (r *Repository) ApplyOAuth2ProviderJITMembership(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, prepared ProviderJITMembership) error {
	return r.applyProviderJITMembership(ctx, w, owner, command, prepared, kernel.Work.SSOOAuth2JITUser)
}
