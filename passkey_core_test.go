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

// passkeyCoreFixture authenticates the policy fixture's actor with a passkey
// session, or a completed passkey/TOTP one, through a core Service whose
// Config selects Passkey or not. It exercises the core read check only; the
// native adapter fences the passkey mapping and factor in Work.
func passkeyCoreFixture(t *testing.T, mfa, selected bool) (*organization.Service, organization.ReadRequest) {
	t.Helper()
	var observed *policyReader
	_, auth, clock, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(r *policyReader, owner *policyOwner) organization.Repository {
		observed = r
		return owner
	})
	policy.outcome = authorization.Allow
	spec, err := observed.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, _ := spec.Authority.Bindings()
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
	vector.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey", Version: 1}}
	if spec.Authority, err = session.NewAuthoritySnapshot(vector); err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.Method, spec.Authentication.Proof.Assurance = "passkey", authentication.AssurancePhishingResistant
	var record session.Session
	if mfa {
		spec.Authentication.Proof.ID = "AwMDAwMDAwMDAwMDAwMDAw"
		spec.Authentication.Proof.Purpose = session.PasskeyMFAPrimaryPurpose
		remember, _ := spec.Remember.Bindings()
		factor, ferr := session.NewMFAAuthentication(session.MFAAuthenticationSpec{
			CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: identity.CommandID(spec.Authentication.Proof.ID),
			ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1},
			Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1,
			FactorAuthorityVersion: 1, ContinuationVersion: 1, Remember: remember,
			VerifiedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt,
		})
		if ferr != nil {
			t.Fatal(ferr)
		}
		record, err = session.NewSessionWithPasskeyMFA(spec, factor)
	} else {
		spec.Authentication.Proof.Purpose = "session-issue"
		record, err = session.NewSession(spec)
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
	service, err := organization.NewService(sessions, owner, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, Passkey: selected, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return service, organization.ReadRequest{Authentication: auth, OrganizationID: owner.view.Organization.ID, CorrelationID: "passkey-core-read"}
}

func TestCoreServiceAuthenticatesPasskeySessionsOnlyWhenSelected(t *testing.T) {
	for _, mfa := range []bool{false, true} {
		unselected, request := passkeyCoreFixture(t, mfa, false)
		if _, err := unselected.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("a passkey session authenticated without Passkey", mfa, err)
		}
		selected, request := passkeyCoreFixture(t, mfa, true)
		if _, err := selected.Get(t.Context(), request); err != nil {
			t.Fatal("a selected passkey session was refused", mfa, err)
		}
	}
}
