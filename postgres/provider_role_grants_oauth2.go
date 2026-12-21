package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ApplyOAuth2ProviderRoleGrantUpdate replaces only the selected provider's
// existing-linked member grants in the original enterprise OAuth2 callback Work.
// Use the original registered owner/command and the existing prepared update;
// verified AssertedAt must already be supplied, not inferred from a clock here.
// Invoke once after native session locks and before the organization fence.
// The SSO owner retains provider/namespace, evidence and final policy admission;
// this adapter creates no account, membership, session or transaction.
func (r *Repository) ApplyOAuth2ProviderRoleGrantUpdate(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, update ProviderRoleGrantUpdate) error {
	return r.applyProviderRoleGrantUpdate(ctx, w, owner, command, update, requireOAuth2ProviderRoleGrantAccount)
}

func requireOAuth2ProviderRoleGrantAccount(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, scope organization.ProviderRoleGrantScope) error {
	if err := validateOAuth2ProviderRoleGrantAccount(command, scope); err != nil {
		return err
	}
	// This clock sample checks current identity expiry; it is not the verified
	// AssertedAt bound into ProviderRoleGrantUpdate by the federation owner.
	_, err := w.RequireSSOOAuth2SigninProviderAccount(ctx, owner, command)
	return err
}

// This validates frozen metadata only. The original registered Work above owns
// current account/credential admission; the SSO owner owns the installed tuple.
func validateOAuth2ProviderRoleGrantAccount(command identity.Command, scope organization.ProviderRoleGrantScope) error {
	account, err := kernel.SSOOAuth2SigninAccount(command)
	if err != nil || account.Account.TenantID != scope.TenantID || account.Account.UserID != scope.UserID {
		return identity.ForbiddenError{}
	}
	return nil
}
