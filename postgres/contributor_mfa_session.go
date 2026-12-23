package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// originalActorAdmission derives the acting user's original directory,
// password and policy expectations from the authenticated session record. A
// single-factor password session uses the original profile. A completed
// password/TOTP session is admitted only when ContributorConfig.MFAPassword
// opts in; OTP and recovery-code MFA sessions deny. It performs no IO.
func originalActorAdmission(c ContributorConfig, record session.Session, b identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	if record.MFAAuthentication() == (session.MFAAuthentication{}) {
		return sessionpg.OriginalSessionAdmission(c.Profile, record, b)
	}
	factor, err := record.MFAAuthentication().Bindings()
	if !c.MFAPassword || err != nil || factor.Method != "totp" {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	return sessionpg.OriginalMFAPasswordSessionAdmission(c.Profile, record, b)
}

// requireActorSessionFactor fences a password/TOTP session's original factor
// enrollment and generation in the same Work, after the actor's directory,
// password and policy. A single-factor session has no factor to fence.
func requireActorSessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session, actor identity.UserID) error {
	if record.MFAAuthentication() == (session.MFAAuthentication{}) {
		return nil
	}
	factor, err := record.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		return identity.ForbiddenError{}
	}
	return mfapg.RequireOrganizationActorTOTPSessionFactor(ctx, w, owner, actor, factor.FactorID, mfapg.TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion})
}

// mfaPasswordProfileConflict reports MFAPassword combined with a profile that
// stays single-factor: active organization, active team, owner transfer or
// lifecycle.
func mfaPasswordProfileConflict(c ContributorConfig) bool {
	return c.MFAPassword && (c.ActiveOrganization || c.ActiveTeam != nil || c.OwnerTransferPrimary != nil || c.Lifecycle.Version != 0)
}
