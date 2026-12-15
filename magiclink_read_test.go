package organization_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// Synthetic observations prove profile selection and organization policy, not
// link consumption, delivery, cookie issuance or native primary authority.
func magicLinkReadFixture(t *testing.T, otherProfile string) (*organization.MagicLinkReader, organization.MagicLinkReadRequest, *policyClock, *oauthReadSessionOwner, *policyOwner, *recordingPolicy) {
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
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationMagicLink}
	metadata, err := session.NewMagicLinkAuthentication(session.MagicLinkAuthenticationSpec{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", RequestCommandID: "AgICAgICAgICAgICAgICAg", CapabilityID: "original-link-grant", IdentifierID: "magic-email", IdentifierVersion: 1, VerificationVersion: 1,
		AuthenticatedAt: spec.IssuedAt.Add(-time.Minute), ValidUntil: spec.IssuedAt.Add(500 * time.Millisecond),
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithMagicLink(spec, metadata)
	if otherProfile == "otp" {
		spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationOTP}
		otp, e := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "challenge", AttemptID: "AwMDAwMDAwMDAwMDAwMDAw", IdentifierID: "magic-email", IdentifierKind: identity.IdentifierEmail, IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: spec.IssuedAt.Add(-time.Minute), ValidUntil: spec.IssuedAt.Add(time.Minute)})
		if e != nil {
			t.Fatal(e)
		}
		record, err = session.NewSessionWithOTP(spec, otp)
	} else if otherProfile != "" {
		spec, err = baseline.observation.Session.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		spec.Authentication.Proof.Method = otherProfile
		record, err = session.NewSession(spec)
	}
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
	service, err := organization.NewMagicLinkReader(sessions, owner, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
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
	return service, organization.MagicLinkReadRequest{TenantID: "tenant-a", Credential: credential, OrganizationID: "org", CorrelationID: "magic-link-read"}, clock, reader, owner, policy
}

func TestMagicLinkReaderPreservesExactCookieAndCurrentReadPolicy(t *testing.T) {
	for _, operation := range []organization.Operation{organization.Get, organization.ListMembers} {
		t.Run(string(operation), func(t *testing.T) {
			service, request, _, reader, owner, policy := magicLinkReadFixture(t, "")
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
				t.Fatal("original MagicLink cookie did not return authorized organization", err)
			}
			spec, _ := reader.observation.Session.Bindings()
			if reader.reads != 1 || reader.lookup.TenantID != request.TenantID || len(reader.lookup.Digests) != 1 || reader.lookup.Digests[0] != spec.Lookup {
				t.Fatal("original cookie lookup changed")
			}
			if policy.calls != 1 || policy.last.Request.Action != authorization.Action(operation) || policy.last.Request.Subject.ID != "actor" || policy.last.Request.Tenant != "tenant-a" {
				t.Fatal("read skipped exact current operation policy")
			}
		})
	}
}

func TestMagicLinkReaderRejectsOtherProfilesAndWithdrawnAuthority(t *testing.T) {
	for _, scenario := range []string{"password", "oauth", "otp", "bearer", "empty-cookie", "foreign-tenant", "stale-identifier", "stale-credential", "inactive-session", "owner-outage"} {
		t.Run(scenario, func(t *testing.T) {
			profile := ""
			if scenario == "password" || scenario == "oauth" || scenario == "otp" {
				profile = scenario
			}
			service, request, _, reader, owner, policy := magicLinkReadFixture(t, profile)
			want := organization.ErrForbidden
			switch scenario {
			case "bearer":
				token, _ := session.NewToken(32)
				request.Credential, _ = session.NewCredential(session.CredentialBearer, token)
			case "empty-cookie":
				request.Credential = session.Credential{}
			case "foreign-tenant":
				request.TenantID = "tenant-b"
			case "stale-identifier", "stale-credential":
				vector, _ := reader.observation.Current.Bindings()
				if scenario == "stale-identifier" {
					vector.Identifier.Version++
				} else {
					vector.Credential.Version++
				}
				reader.observation.Current, _ = session.NewAuthoritySnapshot(vector)
			case "inactive-session":
				reader.observation.Active = false
			case "owner-outage":
				reader.err = session.ErrUnavailable
				want = organization.ErrUnavailable
			}
			if _, err := service.Get(t.Context(), request); !errors.Is(err, want) {
				t.Fatal("unselected or stale authority admitted", err)
			}
			request.Limit = 1
			if _, err := service.ListMembers(t.Context(), request); !errors.Is(err, want) {
				t.Fatal("unselected or stale authority listed members", err)
			}
			if owner.reads != 0 || owner.writes != 0 || policy.calls != 0 {
				t.Fatal("unselected authority reached organization storage or policy")
			}
		})
	}
}

func TestMagicLinkReaderWithholdsDeniedExpiredAndCanceledViews(t *testing.T) {
	for _, scenario := range []string{"removed-member", "archived-organization", "policy-denied", "stale-policy", "original-freshness", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			service, request, clock, reader, owner, policy := magicLinkReadFixture(t, "")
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
			case "stale-policy":
				policy.revision++
			case "original-freshness":
				policy.beforeReturn = func() { clock.now = reader.observation.ValidUntil }
			case "canceled":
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

func TestMagicLinkReaderRejectsInvalidRequestsAndRedacts(t *testing.T) {
	service, request, _, _, _, _ := magicLinkReadFixture(t, "")
	var zero *organization.MagicLinkReader
	if _, err := zero.Get(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil reader accepted", err)
	}
	if _, err := service.Get(nil, request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context accepted", err)
	}
	for _, limit := range []uint32{0, 101} {
		request.Limit = limit
		if _, err := service.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unbounded member list accepted", err)
		}
	}
	request.Limit = 1
	if _, err := service.Get(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("get accepted pagination", err)
	}
	for _, value := range []any{request, *service} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if !strings.Contains(fmt.Sprintf(verb, value), "redacted") {
				t.Fatal("format disclosed credential or collaborators")
			}
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("serialized authentication")
		}
	}
	if _, err := request.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("exported cookie as text", err)
	}
	if _, err := service.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("exported collaborators as text", err)
	}
}
