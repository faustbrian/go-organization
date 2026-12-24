package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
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
// stays single-factor: owner transfer or lifecycle without their TOTP
// profiles. Active organization and active team admit password/TOTP sessions.
func mfaPasswordProfileConflict(c ContributorConfig) bool {
	return c.MFAPassword && (c.OwnerTransferPrimary != nil && c.OwnerTransferTOTPPrimary == nil || c.Lifecycle.Version != 0 && (c.ArchiveTOTPPrimary == nil || c.RestoreTOTPPrimary == nil))
}

// originalOrganizationSessionAdmission derives the original expectations of a
// session that may hold a selected organization. A single-factor password
// session uses the organization password profile; a completed password/TOTP
// bearer or cookie session needs MFAPassword. Other MFA sessions deny. No IO.
func originalOrganizationSessionAdmission(c ContributorConfig, record session.Session, b identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	if record.MFAAuthentication() == (session.MFAAuthentication{}) {
		return sessionpg.OriginalOrganizationPasswordSessionAdmission(c.Profile, record, b)
	}
	if !c.MFAPassword {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	return sessionpg.OriginalOrganizationMFAPasswordSessionAdmission(c.Profile, record, b)
}

// validTOTPPrimaries requires each TOTP profile to be a TOTP source for its
// exact operation and audience, beside its password profile, with MFAPassword.
func validTOTPPrimaries(c ContributorConfig) bool {
	for _, p := range []struct {
		totp, password *passwordpg.ActionPrimarySource
		op             organization.Operation
		audience       string
	}{
		{c.ArchiveTOTPPrimary, c.ArchivePrimary, organization.Archive, c.Lifecycle.ProofAudience},
		{c.RestoreTOTPPrimary, c.RestorePrimary, organization.Restore, c.Lifecycle.ProofAudience},
		{c.OwnerTransferTOTPPrimary, c.OwnerTransferPrimary, organization.OwnerTransfer, ""},
	} {
		if p.totp == nil {
			continue
		}
		if !c.MFAPassword || p.password == nil || !p.totp.TOTP() || p.password.TOTP() {
			return false
		}
		if p.op != organization.OwnerTransfer && !p.totp.Matches(string(p.op), p.audience) {
			return false
		}
	}
	return true
}

// actionPrimary selects the operation's profile for an original session: the
// TOTP profile for a completed password/TOTP session, else the password one.
func actionPrimary(record session.Session, password, totp *passwordpg.ActionPrimarySource) *passwordpg.ActionPrimarySource {
	if record.MFAAuthentication() != (session.MFAAuthentication{}) {
		return totp
	}
	return password
}
