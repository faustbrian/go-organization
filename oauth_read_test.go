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

type oauthReadSessionOwner struct {
	observation session.SessionObservation
	lookup      session.SessionLookup
	reads       int
	err         error
}

func (r *oauthReadSessionOwner) ObserveSession(_ context.Context, lookup session.SessionLookup) (session.SessionObservation, error) {
	r.lookup, r.reads = lookup, r.reads+1
	return r.observation, r.err
}

// This synthetic owner proves core profile selection and read policy only.
// Real OAuth issuance/current credential/factor authority needs native proof.
func oauthReadFixture(t *testing.T, change func(*session.SessionSpec)) (*organization.OAuthReader, organization.OAuthReadRequest, *policyClock, *oauthReadSessionOwner, *policyOwner, *recordingPolicy) {
	t.Helper()
	var baseline *policyReader
	_, authentication, clock, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(r *policyReader, o *policyOwner) organization.Repository {
		baseline = r
		return o
	})
	spec, err := baseline.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.Method = "oauth"
	spec.Authentication.CredentialID = "provider-credential"
	vector, _ := spec.Authority.Bindings()
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/tenant-a/actor", Version: 2}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(&spec)
	}
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	reader := &oauthReadSessionOwner{observation: baseline.observation}
	reader.observation.Session, reader.observation.Current = record, spec.Authority
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := organization.NewOAuthReader(sessions, owner, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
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
	return service, organization.OAuthReadRequest{TenantID: "tenant-a", Credential: credential, OrganizationID: "org", CorrelationID: "oauth-read"}, clock, reader, owner, policy
}

func TestOAuthReaderPreservesExactCookieAndCurrentReadPolicy(t *testing.T) {
	for _, operation := range []organization.Operation{organization.Get, organization.ListMembers} {
		t.Run(string(operation), func(t *testing.T) {
			service, request, _, reader, owner, policy := oauthReadFixture(t, nil)
			var view organization.View
			var err error
			if operation == organization.Get {
				view, err = service.Get(t.Context(), request)
			} else {
				request.Limit = 1
				owner.view.Members = []organization.Member{owner.view.Actor}
				owner.view.NextCursor = owner.view.Actor.UserID
				view, err = service.ListMembers(t.Context(), request)
			}
			if err != nil || view.Organization.ID != "org" || view.Actor.UserID != "actor" || owner.reads != 1 || owner.writes != 0 {
				t.Fatal("original OAuth cookie did not return authorized organization", err)
			}
			spec, _ := reader.observation.Session.Bindings()
			if reader.reads != 1 || reader.lookup.TenantID != request.TenantID || len(reader.lookup.Digests) != 1 || reader.lookup.Digests[0] != spec.Lookup {
				t.Fatal("original cookie lookup was changed")
			}
			if policy.calls != 1 || policy.last.Request.Action != authorization.Action(operation) || policy.last.Request.Subject.ID != "actor" || policy.last.Request.Tenant != "tenant-a" {
				t.Fatal("read skipped exact current operation policy")
			}
		})
	}
}

func TestOAuthReaderRejectsOtherProfilesAndStaleAuthority(t *testing.T) {
	for _, scenario := range []string{"password", "passkey-method", "enterprise-oidc", "enterprise-oauth2", "stronger-assurance", "wrong-purpose", "no-factor-fence", "passkey-bound", "organization-bound", "bearer", "foreign-tenant", "stale-factor", "stale-credential", "inactive-session", "session-owner-outage"} {
		t.Run(scenario, func(t *testing.T) {
			service, request, _, reader, owner, policy := oauthReadFixture(t, func(spec *session.SessionSpec) {
				vector, _ := spec.Authority.Bindings()
				switch scenario {
				case "password":
					spec.Authentication.Proof.Method = "password"
				case "passkey-method":
					spec.Authentication.Proof.Method = "passkey"
				case "enterprise-oidc":
					spec.Authentication.Proof.Method = "sso-oidc"
				case "enterprise-oauth2":
					spec.Authentication.Proof.Method = "sso-oauth2"
				case "stronger-assurance":
					spec.Authentication.Proof.Assurance = auth.AssurancePhishingResistant
				case "wrong-purpose":
					spec.Authentication.Proof.Purpose = "different-purpose"
				case "no-factor-fence":
					vector.Factor = session.OptionalAuthorityBinding{}
				case "passkey-bound":
					vector.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey/rp/actor", Version: 1}}
				case "organization-bound":
					vector.ActiveOrganizationID = "org"
					vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization/org", Version: 7}}
				}
				var err error
				spec.Authority, err = session.NewAuthoritySnapshot(vector)
				if err != nil {
					t.Fatal(err)
				}
			})
			want := organization.ErrForbidden
			switch scenario {
			case "bearer":
				token, _ := session.NewToken(32)
				request.Credential, _ = session.NewCredential(session.CredentialBearer, token)
			case "foreign-tenant":
				request.TenantID = "tenant-b"
			case "stale-factor", "stale-credential":
				vector, _ := reader.observation.Current.Bindings()
				if scenario == "stale-factor" {
					vector.Factor.Binding.Version++
				} else {
					vector.Credential.Version++
				}
				reader.observation.Current, _ = session.NewAuthoritySnapshot(vector)
			case "inactive-session":
				reader.observation.Active = false
			case "session-owner-outage":
				reader.err = session.ErrUnavailable
				want = organization.ErrUnavailable
			}
			if _, err := service.Get(t.Context(), request); !errors.Is(err, want) {
				t.Fatal("unselected or stale authority admitted", err)
			}
			request.Limit = 10
			if _, err := service.ListMembers(t.Context(), request); !errors.Is(err, want) {
				t.Fatal("unselected or stale authority listed members", err)
			}
			if owner.reads != 0 || owner.writes != 0 || policy.calls != 0 {
				t.Fatal("unselected authority reached organization storage or policy")
			}
			if scenario == "bearer" && reader.reads != 0 {
				t.Fatal("bearer reached cookie session authority")
			}
		})
	}
}

func TestOAuthReaderDoesNotReleaseDeniedExpiredOrMalformedView(t *testing.T) {
	for _, scenario := range []string{"removed-member", "archived-organization", "foreign-member", "policy-denied", "stale-policy", "expired-after-policy", "canceled-after-policy", "oversized-page", "unordered-page"} {
		t.Run(scenario, func(t *testing.T) {
			service, request, clock, reader, owner, policy := oauthReadFixture(t, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := organization.ErrForbidden
			switch scenario {
			case "removed-member":
				owner.view.Actor.Active = false
			case "archived-organization":
				owner.view.Organization.Active = false
			case "foreign-member":
				owner.view.Actor.TenantID = "tenant-b"
			case "policy-denied":
				policy.outcome = authorization.Deny
			case "stale-policy":
				policy.revision++
			case "expired-after-policy":
				policy.beforeReturn = func() { clock.now = reader.observation.ValidUntil }
			case "canceled-after-policy":
				policy.beforeReturn = cancel
				want = context.Canceled
			case "oversized-page", "unordered-page":
				owner.view.Members = []organization.Member{owner.view.Actor, owner.view.Actor}
			}
			var view organization.View
			var err error
			if scenario == "oversized-page" || scenario == "unordered-page" {
				request.Limit = 1
				if scenario == "unordered-page" {
					request.Limit = 2
					want = organization.ErrUnavailable
				}
				view, err = service.ListMembers(ctx, request)
			} else {
				view, err = service.Get(ctx, request)
			}
			if !errors.Is(err, want) || view.Organization.ID != "" || len(view.Members) != 0 || owner.writes != 0 {
				t.Fatal("denied, expired or malformed read released a view", err)
			}
		})
	}
}

func TestOAuthReaderRejectsInvalidRequestsAndRedacts(t *testing.T) {
	service, request, _, _, _, _ := oauthReadFixture(t, nil)
	var zero *organization.OAuthReader
	if _, err := zero.Get(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil reader accepted", err)
	}
	if _, err := service.Get(nil, request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context accepted", err)
	}
	if _, err := service.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("unbounded member list accepted", err)
	}
	request.Limit = 101
	if _, err := service.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("excessive member list accepted", err)
	}
	request.Limit = 1
	if _, err := service.Get(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("get pagination accepted", err)
	}
	request.Limit = 0
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := service.Get(canceled, request); !errors.Is(err, context.Canceled) {
		t.Fatal("caller cancellation lost", err)
	}
	request.CorrelationID = "private-scope-marker"
	for _, value := range []any{request, organization.OAuthReader{}} {
		if strings.Contains(fmt.Sprintf("%+v", value), "private-scope-marker") {
			t.Fatal("formatting disclosed scope")
		}
		if _, err := json.Marshal(value); !errors.Is(err, organization.ErrSensitiveSerialization) {
			t.Fatal("implicit JSON exported authority", err)
		}
	}
}
