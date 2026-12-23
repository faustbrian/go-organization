package organization_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// mfaPasswordCoreFixture authenticates the policy fixture's actor with a
// completed password session of the given MFA method through a core Service
// whose Config selects MFAPassword or not. It exercises the core read check,
// not native factor fencing.
func mfaPasswordCoreFixture(t *testing.T, method string, selected bool) (*organization.Service, organization.ReadRequest, *policyOwner) {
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
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{
		CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: identity.CommandID(spec.Authentication.Proof.ID),
		ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1},
		Method: method, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1,
		FactorAuthorityVersion: 1, ContinuationVersion: 1, Remember: remember,
		VerifiedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(spec, factor)
	if err != nil {
		t.Fatal(err)
	}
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

func TestCoreServiceRefusesOTPSessionsEvenWhenSelected(t *testing.T) {
	service, request, _ := mfaPasswordCoreFixture(t, "otp", true)
	if _, err := service.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("an OTP-method MFA session authenticated", err)
	}
}
