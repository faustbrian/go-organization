package organization_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// passwordTOTPObservation replaces the trusted reader's projection with a
// completed password/TOTP record of the same session. It isolates the core
// admission contract; it is not proof of a native login or MFA ceremony.
func passwordTOTPObservation(t *testing.T, reader *policyReader, method string) {
	t.Helper()
	spec, err := reader.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, _ := spec.Authority.Bindings()
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 3}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.ID = "AwMDAwMDAwMDAwMDAwMDAw"
	spec.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	remember, _ := spec.Remember.Bindings()
	factorSpec := session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AwMDAwMDAwMDAwMDAwMDAw", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: method, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 2, FactorAuthorityVersion: 3, ContinuationVersion: 1, Remember: remember, VerifiedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt}
	if method == "recovery-code" {
		factorSpec.RecoverySetID, factorSpec.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 1
	}
	factor, err := session.NewMFAAuthentication(factorSpec)
	if err != nil {
		t.Fatal(err)
	}
	reader.observation.Session, err = session.NewSessionWithPasswordMFA(spec, factor)
	if err != nil {
		t.Fatal(err)
	}
	reader.observation.Current = spec.Authority
}

func TestActiveOrganizationAdmitsPasswordMFAOnlyWithMFAPassword(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mfa    bool
		method string
		admit  bool
		// selection marks a session the core admits that go-identity's
		// selection command then refuses: its record cannot carry a
		// selected organization.
		selection bool
	}{
		{"without MFAPassword", false, "totp", false, false},
		{"TOTP with MFAPassword", true, "totp", true, false},
		{"recovery code with MFAPassword", true, "recovery-code", false, false},
		// go-identity session records carry a selected organization only
		// for TOTP, so OTP and security-key sessions pass the core gate and
		// are refused by the selection command, before any write.
		{"OTP with MFAPassword", true, "otp", false, true},
		{"security key with MFAPassword", true, "security-key", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reader *policyReader
			_, auth, at, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(r *policyReader, o *policyOwner) organization.Repository { reader = r; return o })
			key, _ := session.NewDigestKey(1, make([]byte, 32))
			sessions, err := session.NewOrganizationBearerProfileSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: at, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, []session.AuthenticationKind{session.AuthenticationVerified}, "native-password-organization-v1")
			if err != nil {
				t.Fatal(err)
			}
			s, err := organization.NewActiveOrganizationService(sessions, owner, policy, organization.Config{Clock: at, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, MFAPassword: tc.mfa, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
			if err != nil {
				t.Fatal(err)
			}
			passwordTOTPObservation(t, reader, tc.method)
			id, _ := identity.NewCommandID()
			command, err := s.PrepareActiveSet(t.Context(), organization.ActiveOrganizationRequest{Authentication: auth, CommandID: id, SessionID: "session-a", OrganizationID: "org", CorrelationID: "mfa-selection"})
			if tc.admit {
				if err != nil || command == (organization.Command{}) {
					t.Fatal("password/TOTP session could not prepare an organization selection", err)
				}
				return
			}
			if tc.selection {
				if !errors.Is(err, organization.ErrForbidden) || command != (organization.Command{}) || owner.reads == 0 || owner.writes != 0 {
					t.Fatal("password/MFA session did not pass the core gate and stop at the selection command", err)
				}
				return
			}
			if !errors.Is(err, organization.ErrForbidden) || command != (organization.Command{}) || owner.reads != 0 || owner.writes != 0 {
				t.Fatal("password/MFA session reached protected selection", err)
			}
		})
	}
}
