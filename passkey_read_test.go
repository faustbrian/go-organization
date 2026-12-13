package organization_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// This exercises the core selector and shared read policy, not native passkey
// issuance or the PostgreSQL owner's current RP/mapping/known-empty checks.
func passkeyReadFixture(t *testing.T, change func(*session.SessionSpec), mfa bool) (*organization.PasskeyReader, organization.PasskeyReadRequest, *policyClock, *policyReader, *policyOwner, *recordingPolicy) {
	t.Helper()
	var reader *policyReader
	_, authentication, clock, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(r *policyReader, o *policyOwner) organization.Repository {
		reader = r
		return o
	})
	spec, err := reader.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.Method = "passkey"
	spec.Authentication.Proof.Assurance = auth.AssurancePhishingResistant
	spec.Authentication.CredentialID = "passkey-a"
	vector, _ := spec.Authority.Bindings()
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/tenant-a/actor", Version: 2}}
	vector.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey/rp-a/actor", Version: 3}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(&spec)
	}
	if mfa {
		spec.Authentication.Proof.Purpose = session.PasskeyMFAPrimaryPurpose
		spec.Authentication.Proof.ID = "AQEBAQEBAQEBAQEBAQEBAQ"
		remember, _ := spec.Remember.Bindings()
		factor, factorErr := session.NewMFAAuthentication(session.MFAAuthenticationSpec{
			CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ",
			ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1,
			FactorAuthorityVersion: 2, ContinuationVersion: 1, Remember: remember, VerifiedAt: spec.IssuedAt, ValidUntil: spec.IssuedAt.Add(time.Minute),
		})
		if factorErr != nil {
			t.Fatal(factorErr)
		}
		reader.observation.Session, err = session.NewSessionWithPasskeyMFA(spec, factor)
	} else {
		reader.observation.Session, err = session.NewSession(spec)
	}
	if err != nil {
		t.Fatal(err)
	}
	reader.observation.Current = spec.Authority
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := organization.NewPasskeyReader(sessions, owner, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(authentication.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	return service, organization.PasskeyReadRequest{TenantID: "tenant-a", Credential: credential, OrganizationID: "org", CorrelationID: "passkey-read"}, clock, reader, owner, policy
}

func TestPasskeyReaderPreservesCurrentMembershipAndOperationPolicy(t *testing.T) {
	for _, operation := range []organization.Operation{organization.Get, organization.ListMembers} {
		t.Run(string(operation), func(t *testing.T) {
			service, request, _, _, owner, policy := passkeyReadFixture(t, nil, false)
			var view organization.View
			var err error
			if operation == organization.Get {
				view, err = service.Get(t.Context(), request)
			} else {
				request.Limit = 10
				owner.view.Members = []organization.Member{owner.view.Actor}
				view, err = service.ListMembers(t.Context(), request)
			}
			if err != nil || view.Organization.ID != "org" || view.Actor.UserID != "actor" || owner.reads != 1 || owner.writes != 0 {
				t.Fatal("exact passkey read did not return the authorized organization", err)
			}
			if policy.calls != 1 || policy.last.Request.Action != authorization.Action(operation) || policy.last.Request.Subject.ID != "actor" || policy.last.Request.Tenant != "tenant-a" {
				t.Fatal("read skipped exact current operation policy")
			}
		})
	}
}

func TestPasskeyReaderRejectsOtherAuthenticationProfiles(t *testing.T) {
	for _, scenario := range []string{"password", "single-factor-assurance", "wrong-purpose", "no-passkey", "no-factor-fence", "organization-bound", "mfa-passkey", "bearer", "foreign-tenant", "stale-passkey", "stale-factor", "inactive-session"} {
		t.Run(scenario, func(t *testing.T) {
			service, request, _, reader, owner, policy := passkeyReadFixture(t, func(spec *session.SessionSpec) {
				vector, _ := spec.Authority.Bindings()
				switch scenario {
				case "password":
					spec.Authentication.Proof.Method = "password"
					spec.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
				case "single-factor-assurance":
					spec.Authentication.Proof.Assurance = auth.AssuranceSingleFactor
				case "wrong-purpose":
					spec.Authentication.Proof.Purpose = "different-purpose"
				case "no-passkey":
					vector.Passkey = session.OptionalAuthorityBinding{}
				case "no-factor-fence":
					vector.Factor = session.OptionalAuthorityBinding{}
				case "organization-bound":
					vector.ActiveOrganizationID = "org"
					vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization/org", Version: 7}}
				}
				var err error
				spec.Authority, err = session.NewAuthoritySnapshot(vector)
				if err != nil {
					t.Fatal(err)
				}
			}, scenario == "mfa-passkey")
			switch scenario {
			case "bearer":
				token, _ := session.NewToken(32)
				request.Credential, _ = session.NewCredential(session.CredentialBearer, token)
			case "foreign-tenant":
				request.TenantID = "tenant-b"
			case "stale-passkey", "stale-factor":
				vector, _ := reader.observation.Current.Bindings()
				if scenario == "stale-passkey" {
					vector.Passkey.Binding.Version++
				} else {
					vector.Factor.Binding.Version++
				}
				reader.observation.Current, _ = session.NewAuthoritySnapshot(vector)
			case "inactive-session":
				reader.observation.Active = false
			}
			if _, err := service.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
				t.Fatal("unselected or stale authority admitted", err)
			}
			request.Limit = 10
			if _, err := service.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
				t.Fatal("unselected or stale authority listed members", err)
			}
			if owner.reads != 0 || owner.writes != 0 || policy.calls != 0 {
				t.Fatal("unselected authority reached organization storage or policy")
			}
		})
	}
}

func TestPasskeyReaderDoesNotReleaseDeniedOrExpiredView(t *testing.T) {
	for _, scenario := range []string{"removed-member", "archived-organization", "policy-denied", "expired-after-policy", "canceled-after-policy"} {
		t.Run(scenario, func(t *testing.T) {
			service, request, clock, reader, owner, policy := passkeyReadFixture(t, nil, false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := organization.ErrForbidden
			switch scenario {
			case "removed-member":
				owner.view.Actor.Active = false
			case "archived-organization":
				owner.view.Organization.Active = false
			case "policy-denied":
				policy.outcome = authorization.Deny
			case "expired-after-policy":
				policy.beforeReturn = func() { clock.now = reader.observation.ValidUntil }
			case "canceled-after-policy":
				policy.beforeReturn = cancel
				want = context.Canceled
			}
			view, err := service.Get(ctx, request)
			if !errors.Is(err, want) || view.Organization.ID != "" || len(view.Members) != 0 || owner.writes != 0 {
				t.Fatal("denied or expired read released a view", err)
			}
		})
	}
}

func TestPasskeyReaderRejectsInvalidRequestsAndRedacts(t *testing.T) {
	service, request, _, _, _, _ := passkeyReadFixture(t, nil, false)
	var zero *organization.PasskeyReader
	if _, err := zero.Get(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil reader accepted", err)
	}
	if _, err := service.Get(nil, request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context accepted", err)
	}
	if _, err := service.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("unbounded member list accepted", err)
	}
	request.Limit = 1
	if _, err := service.Get(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("get pagination accepted", err)
	}
	request.CorrelationID = "private-scope-marker"
	for _, value := range []any{request, organization.PasskeyReader{}} {
		if strings.Contains(fmt.Sprintf("%+v", value), "private-scope-marker") {
			t.Fatal("formatting disclosed scope")
		}
		if _, err := json.Marshal(value); !errors.Is(err, organization.ErrSensitiveSerialization) {
			t.Fatal("implicit JSON exported authority", err)
		}
	}
}
