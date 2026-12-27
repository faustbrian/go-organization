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
// single-factor password session uses the original profile. A password
// session completed with TOTP, OTP or a security key is admitted only when
// ContributorConfig.MFAPassword opts in; recovery-code sessions deny. It
// performs no IO.
func originalActorAdmission(c ContributorConfig, record session.Session, b identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	if record.MFAAuthentication() == (session.MFAAuthentication{}) {
		return sessionpg.OriginalSessionAdmission(c.Profile, record, b)
	}
	factor, err := record.MFAAuthentication().Bindings()
	if !c.MFAPassword || err != nil || !actorSessionFactorMethod(factor.Method) {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	return sessionpg.OriginalMFAPasswordSessionAdmission(c.Profile, record, b)
}

// actorSessionFactorMethod is a factor whose completed password session may
// act in organization Work: TOTP, OTP or a security key, never a recovery code.
func actorSessionFactorMethod(method string) bool {
	return method == "totp" || method == "otp" || method == "security-key"
}

// requireActorSessionFactor fences a password/MFA session's original factor
// (TOTP, OTP or security key) and generation in the same Work, after the
// actor's directory, password and policy. A single-factor session has no
// factor to fence. The session's user must be the acting user.
func requireActorSessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session, actor identity.UserID) error {
	if record.MFAAuthentication() == (session.MFAAuthentication{}) {
		return nil
	}
	s, err := record.Bindings()
	factor, fe := record.MFAAuthentication().Bindings()
	if err != nil || fe != nil || s.UserID != actor || !actorSessionFactorMethod(factor.Method) {
		return identity.ForbiddenError{}
	}
	return mfapg.RequireOrganizationActorSessionFactor(ctx, w, owner, record)
}

// mfaPasswordProfileConflict reports MFAPassword combined with a profile that
// stays single-factor: owner transfer or lifecycle without their TOTP
// profiles. Active organization and active team admit password/TOTP sessions.
func mfaPasswordProfileConflict(c ContributorConfig) bool {
	return c.MFAPassword && (c.OwnerTransferPrimary != nil && c.OwnerTransferTOTPPrimary == nil || c.Lifecycle.Version != 0 && (c.ArchiveTOTPPrimary == nil || c.RestoreTOTPPrimary == nil))
}

// originalOrganizationSessionAdmission derives the original expectations of a
// session that may hold a selected organization. A single-factor password
// session uses the organization password profile; a password session
// completed with TOTP, OTP or a security key needs MFAPassword. Recovery-code
// sessions deny. No IO.
func originalOrganizationSessionAdmission(c ContributorConfig, record session.Session, b identity.CommandBinding) (kernel.DirectoryAuthorityAdmission, kernel.CredentialAdmission, kernel.UserAuthorizationAdmission, error) {
	if record.MFAAuthentication() == (session.MFAAuthentication{}) {
		return sessionpg.OriginalOrganizationPasswordSessionAdmission(c.Profile, record, b)
	}
	if !c.MFAPassword {
		return kernel.DirectoryAuthorityAdmission{}, kernel.CredentialAdmission{}, kernel.UserAuthorizationAdmission{}, identity.ForbiddenError{}
	}
	return sessionpg.OriginalOrganizationMFAPasswordSessionAdmission(c.Profile, record, b)
}

// validTOTPPrimaries requires each TOTP profile to be a TOTP source, and each
// OTP profile an OTP source beside the operation's TOTP profile, for its
// exact operation and audience, beside its password profile, with
// MFAPassword.
func validTOTPPrimaries(c ContributorConfig) bool {
	for _, p := range []struct {
		factor, totp, password *passwordpg.ActionPrimarySource
		method                 string
		op                     organization.Operation
		audience               string
	}{
		{c.ArchiveTOTPPrimary, c.ArchiveTOTPPrimary, c.ArchivePrimary, "totp", organization.Archive, c.Lifecycle.ProofAudience},
		{c.RestoreTOTPPrimary, c.RestoreTOTPPrimary, c.RestorePrimary, "totp", organization.Restore, c.Lifecycle.ProofAudience},
		{c.OwnerTransferTOTPPrimary, c.OwnerTransferTOTPPrimary, c.OwnerTransferPrimary, "totp", organization.OwnerTransfer, ""},
		{c.ArchiveOTPPrimary, c.ArchiveTOTPPrimary, c.ArchivePrimary, "otp", organization.Archive, c.Lifecycle.ProofAudience},
		{c.RestoreOTPPrimary, c.RestoreTOTPPrimary, c.RestorePrimary, "otp", organization.Restore, c.Lifecycle.ProofAudience},
		{c.OwnerTransferOTPPrimary, c.OwnerTransferTOTPPrimary, c.OwnerTransferPrimary, "otp", organization.OwnerTransfer, ""},
	} {
		if p.factor == nil {
			continue
		}
		if !c.MFAPassword || p.password == nil || p.totp == nil || p.factor.FactorMethod() != p.method || p.password.TOTP() {
			return false
		}
		if p.op != organization.OwnerTransfer && !p.factor.Matches(string(p.op), p.audience) {
			return false
		}
	}
	return true
}

// factorPrimary is the factor-backed profile for a proof of method: the
// TOTP or the OTP profile, never the other and never the password one.
func factorPrimary(method string, totp, otp *passwordpg.ActionPrimarySource) *passwordpg.ActionPrimarySource {
	switch method {
	case "totp":
		return totp
	case "otp":
		return otp
	default:
		return nil
	}
}

// preparedPrimary selects a new command's profile: an MFA-enrolled actor's
// proof selects the factor profile of its kind, and an unenrolled actor
// uses the password profile.
func preparedPrimary(enrolled bool, proofMethod string, password, totp, otp *passwordpg.ActionPrimarySource) *passwordpg.ActionPrimarySource {
	if enrolled {
		return factorPrimary(proofMethod, totp, otp)
	}
	return password
}

// restoredPrimary selects an original command's profile from the proof
// method it retains: a factor proof restores through that factor's
// profile, a password proof through the password profile when its
// original session was single-factor.
func restoredPrimary(record session.Session, command identity.Command, password, totp, otp *passwordpg.ActionPrimarySource) *passwordpg.ActionPrimarySource {
	method, err := passwordpg.ActionPrimaryCommandProofMethod(command)
	if err != nil {
		return nil
	}
	if primary := factorPrimary(method, totp, otp); primary != nil {
		return primary
	}
	if record.MFAAuthentication() != (session.MFAAuthentication{}) || method == "totp" || method == "otp" {
		return nil
	}
	return password
}
