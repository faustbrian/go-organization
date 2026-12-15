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

type otpReadSessionOwner struct {
	observation session.SessionObservation
	lookup      session.SessionLookup
	reads       int
}

func (r *otpReadSessionOwner) ObserveSession(_ context.Context, lookup session.SessionLookup) (session.SessionObservation, error) {
	r.lookup, r.reads = lookup, r.reads+1
	return r.observation, nil
}

// Core profile/policy proof only. Native OTP identifier/directory authority is
// supplied by session/postgres.NewOTPSessionService, never this synthetic owner.
func otpReadFixture(t *testing.T, kind identity.IdentifierKind, passwordProfile bool) (*organization.OTPReader, organization.OTPReadRequest, *policyClock, *otpReadSessionOwner, *policyOwner, *recordingPolicy) {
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
	record := baseline.observation.Session
	if !passwordProfile {
		spec.IssuedAt, spec.LastActivityAt = clock.now.Add(-2*time.Minute), clock.now
		spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationOTP}
		// Issuance precedes the original OTP deadline, which is now history.
		metadata, err := session.NewOTPAuthentication(session.OTPAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", SendCommandID: "AgICAgICAgICAgICAgICAg", ChallengeID: "otp-read-challenge", AttemptID: "AwMDAwMDAwMDAwMDAwMDAw", IdentifierID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", IdentifierKind: kind, IdentifierVersion: 3, VerificationVersion: 5, AuthenticatedAt: spec.IssuedAt.Add(-time.Minute), ValidUntil: spec.IssuedAt.Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		record, err = session.NewSessionWithOTP(spec, metadata)
		if err != nil {
			t.Fatal(err)
		}
	}
	reader := &otpReadSessionOwner{observation: baseline.observation}
	reader.observation.Session, reader.observation.Current = record, spec.Authority
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	sessions, err := session.NewProfileSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, session.AuthenticationOTP, "organization-otp-read")
	if err != nil {
		t.Fatal(err)
	}
	service, err := organization.NewOTPReader(sessions, owner, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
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
	return service, organization.OTPReadRequest{TenantID: "tenant-a", Credential: credential, OrganizationID: "org", CorrelationID: "otp-read"}, clock, reader, owner, policy
}

func TestOTPReaderUsesExactOriginalCookieAndCurrentReadPolicy(t *testing.T) {
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		for _, op := range []organization.Operation{organization.Get, organization.ListMembers} {
			t.Run(string(kind)+"/"+string(op), func(t *testing.T) {
				service, request, _, reader, owner, policy := otpReadFixture(t, kind, false)
				var view organization.View
				var err error
				if op == organization.Get {
					view, err = service.Get(t.Context(), request)
				} else {
					request.Limit = 1
					owner.view.Members = []organization.Member{owner.view.Actor}
					owner.view.NextCursor = owner.view.Actor.UserID
					view, err = service.ListMembers(t.Context(), request)
				}
				if err != nil || view.Organization.ID != "org" || view.Actor.UserID != "actor" || owner.reads != 1 || owner.writes != 0 {
					t.Fatal("original OTP cookie did not return current authorized organization", err)
				}
				spec, _ := reader.observation.Session.Bindings()
				if reader.reads != 1 || reader.lookup.TenantID != request.TenantID || len(reader.lookup.Digests) != 1 || reader.lookup.Digests[0] != spec.Lookup {
					t.Fatal("OTP read changed exact cookie lookup")
				}
				if policy.calls != 1 || policy.last.Request.Action != authorization.Action(op) || policy.last.Request.Subject.ID != "actor" || policy.last.Request.Tenant != "tenant-a" {
					t.Fatal("OTP read skipped current operation policy")
				}
			})
		}
	}
}

func TestOTPReaderDeniesUnsupportedOrWithdrawnReads(t *testing.T) {
	for _, scenario := range []string{"password-profile", "bearer", "removed-member", "archived-organization", "policy-denied", "original-freshness", "canceled"} {
		t.Run(scenario, func(t *testing.T) {
			service, request, clock, reader, owner, policy := otpReadFixture(t, identity.IdentifierEmail, scenario == "password-profile")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := organization.ErrForbidden
			switch scenario {
			case "bearer":
				token, err := session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
				request.Credential, err = session.NewCredential(session.CredentialBearer, token)
				if err != nil {
					t.Fatal(err)
				}
			case "removed-member":
				owner.view.Actor.Active = false
			case "archived-organization":
				owner.view.Organization.Active = false
			case "policy-denied":
				policy.outcome = authorization.Deny
			case "original-freshness":
				policy.beforeReturn = func() { clock.now = reader.observation.ValidUntil }
			case "canceled":
				policy.beforeReturn = cancel
				want = context.Canceled
			}
			view, err := service.Get(ctx, request)
			if !errors.Is(err, want) || view.Organization.ID != "" || owner.writes != 0 {
				t.Fatal("unsupported or withdrawn read released a view", err)
			}
			if scenario == "bearer" && reader.reads != 0 || scenario == "password-profile" && owner.reads != 0 {
				t.Fatal("unsupported credential fell back to another owner")
			}
		})
	}
}

func TestOTPReaderListOrganizationsRetainsVisibleCurrentSelfCursor(t *testing.T) {
	service, read, _, sessions, owner, policy := otpReadFixture(t, identity.IdentifierEmail, false)
	for _, id := range []organization.ID{"a", "b", "c"} {
		org, member := owner.view.Organization, owner.view.Actor
		org.ID, org.Slug, org.Name = id, string(id), "Organization "+string(id)
		member.OrganizationID = id
		owner.organizations = append(owner.organizations, organization.OrganizationListEntry{Organization: org, Member: member})
	}
	policy.beforeReturn = func() {
		policy.outcome = authorization.Allow
		if policy.last.Request.Resource.ID == "b" {
			policy.outcome = authorization.Deny
		}
	}
	request := organization.OTPListOrganizationsRequest{TenantID: read.TenantID, Credential: read.Credential, Limit: 1, CorrelationID: "otp-self-list"}
	first, err := service.ListOrganizations(t.Context(), request)
	if err != nil || len(first.Organizations) != 1 || first.Organizations[0].ID != "a" || first.NextCursor == "" {
		t.Fatal("OTP current-self first visible page", err)
	}
	if sessions.reads != 2 || owner.listQuery.ActorID != "actor" || owner.listQuery.TenantID != read.TenantID || owner.listQuery.MaximumRows != 100 || owner.writes != 0 {
		t.Fatal("OTP list skipped exact-cookie revalidation or current bounded self scope")
	}
	request.Cursor = first.NextCursor
	second, err := service.ListOrganizations(t.Context(), request)
	if err != nil || len(second.Organizations) != 1 || second.Organizations[0].ID != "c" || second.NextCursor != "" {
		t.Fatal("OTP current-self visible continuation", err)
	}
	policy.beforeReturn = func() { sessions.observation.Active = false }
	if got, err := service.ListOrganizations(t.Context(), organization.OTPListOrganizationsRequest{TenantID: read.TenantID, Credential: read.Credential, Limit: 1, CorrelationID: "otp-withdrawn"}); !errors.Is(err, organization.ErrForbidden) || len(got.Organizations) != 0 || got.NextCursor != "" {
		t.Fatal("late session withdrawal released an OTP organization page", err)
	}
}

func TestOTPReaderValidatesAndRedacts(t *testing.T) {
	service, request, _, _, _, _ := otpReadFixture(t, identity.IdentifierEmail, false)
	var zero *organization.OTPReader
	if _, err := zero.Get(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil OTP reader accepted", err)
	}
	if _, err := service.Get(nil, request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context accepted", err)
	}
	if _, err := service.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("unbounded member read accepted", err)
	}
	if _, err := service.ListOrganizations(t.Context(), organization.OTPListOrganizationsRequest{TenantID: request.TenantID, Credential: request.Credential, CorrelationID: "invalid-page"}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("unbounded self listing accepted", err)
	}
	for _, value := range []any{organization.OTPReadRequest{TenantID: "private-marker"}, organization.OTPListOrganizationsRequest{TenantID: "private-marker"}, organization.OTPReader{}} {
		if strings.Contains(fmt.Sprintf("%+v", value), "private-marker") {
			t.Fatal("OTP read diagnostics disclosed scope")
		}
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("OTP read value serialized credential custody")
		}
		if _, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil {
			t.Fatal("OTP read value exported credential custody as text")
		}
	}
}
