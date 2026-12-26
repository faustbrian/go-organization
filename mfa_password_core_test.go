package organization_test

import (
	"context"
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// mfaPasswordCoreFixture authenticates the policy fixture's actor with a
// completed password session of the given MFA method through a core Service
// whose Config selects MFAPassword or not. It exercises the core read check,
// not native factor fencing.
func mfaPasswordCoreFixture(t *testing.T, method string, selected bool, build ...func(session.SessionSpec, session.AuthoritySnapshotSpec, session.MFAAuthenticationSpec) (session.Session, error)) (*organization.Service, organization.ReadRequest, *policyOwner) {
	t.Helper()
	var observed *policyReader
	_, authentication, clock, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(r *policyReader, owner *policyOwner) organization.Repository {
		observed = r
		return owner
	})
	policy.outcome = authorization.Allow
	spec, err := observed.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.ID = "AwMDAwMDAwMDAwMDAwMDAw"
	spec.Authentication.Proof.Purpose = "identity.password.mfa-primary"
	remember, err := spec.Remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factorSpec := session.MFAAuthenticationSpec{
		CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: identity.CommandID(spec.Authentication.Proof.ID),
		ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1},
		Method: method, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1,
		FactorAuthorityVersion: 1, ContinuationVersion: 1, Remember: remember,
		VerifiedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt,
	}
	if method == "recovery-code" {
		factorSpec.RecoverySetID, factorSpec.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 1
	}
	var record session.Session
	if len(build) == 1 {
		record, err = build[0](spec, vector, factorSpec)
	} else {
		var factor session.MFAAuthentication
		factor, err = session.NewMFAAuthentication(factorSpec)
		if err == nil {
			record, err = session.NewSessionWithPasswordMFA(spec, factor)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	spec, _ = record.Bindings()
	reader := &mfaOrganizationSessionReader{observation: observed.observation}
	reader.observation.Session, reader.observation.Current = record, spec.Authority
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := organization.NewService(sessions, owner, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, MFAPassword: selected, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return service, organization.ReadRequest{Authentication: authentication, OrganizationID: owner.view.Organization.ID, CorrelationID: "mfa-core-read"}, owner
}

func TestCoreServiceAuthenticatesTOTPSessionsOnlyWhenSelected(t *testing.T) {
	unselected, request, _ := mfaPasswordCoreFixture(t, "totp", false)
	if _, err := unselected.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("a password/TOTP session authenticated without MFAPassword", err)
	}
	selected, request, _ := mfaPasswordCoreFixture(t, "totp", true)
	if _, err := selected.Get(t.Context(), request); err != nil {
		t.Fatal("a selected password/TOTP session was refused", err)
	}
}

func TestCoreServiceAuthenticatesOTPAndSecurityKeySessionsOnlyWhenSelected(t *testing.T) {
	for _, method := range []string{"otp", "security-key"} {
		unselected, request, _ := mfaPasswordCoreFixture(t, method, false)
		if _, err := unselected.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("a password/MFA session authenticated without MFAPassword", method, err)
		}
		selected, request, _ := mfaPasswordCoreFixture(t, method, true)
		if _, err := selected.Get(t.Context(), request); err != nil {
			t.Fatal("a selected password/MFA session was refused", method, err)
		}
	}
}

func TestCoreServiceRefusesOtherSessionProfilesEvenWhenSelected(t *testing.T) {
	for name, build := range map[string]func(session.SessionSpec, session.AuthoritySnapshotSpec, session.MFAAuthenticationSpec) (session.Session, error){
		"recovery-code": func(spec session.SessionSpec, _ session.AuthoritySnapshotSpec, f session.MFAAuthenticationSpec) (session.Session, error) {
			factor, err := session.NewMFAAuthentication(f)
			if err != nil {
				return session.Session{}, err
			}
			return session.NewSessionWithPasswordMFA(spec, factor)
		},
		// MFA records never carry an organization; the organization-scoped
		// profile is a selected single-factor password session.
		"organization-scoped": func(spec session.SessionSpec, v session.AuthoritySnapshotSpec, _ session.MFAAuthenticationSpec) (session.Session, error) {
			v.Factor = session.OptionalAuthorityBinding{}
			v.ActiveOrganizationID = "organization-a"
			v.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization", Version: 1}}
			var err error
			if spec.Authority, err = session.NewAuthoritySnapshot(v); err != nil {
				return session.Session{}, err
			}
			spec.Authentication.Proof.Purpose = "session-issue"
			return session.NewSession(spec)
		},
		"passkey": func(spec session.SessionSpec, v session.AuthoritySnapshotSpec, f session.MFAAuthenticationSpec) (session.Session, error) {
			v.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey", Version: 1}}
			var err error
			if spec.Authority, err = session.NewAuthoritySnapshot(v); err != nil {
				return session.Session{}, err
			}
			spec.Authentication.Proof.Method = "passkey"
			spec.Authentication.Proof.Assurance = authentication.AssurancePhishingResistant
			spec.Authentication.Proof.Purpose = session.PasskeyMFAPrimaryPurpose
			factor, err := session.NewMFAAuthentication(f)
			if err != nil {
				return session.Session{}, err
			}
			return session.NewSessionWithPasskeyMFA(spec, factor)
		},
	} {
		t.Run(name, func(t *testing.T) {
			method := "totp"
			if name == "recovery-code" {
				method = "recovery-code"
			}
			service, request, _ := mfaPasswordCoreFixture(t, method, true, build)
			if _, err := service.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
				t.Fatal("another session profile authenticated", err)
			}
		})
	}
}
