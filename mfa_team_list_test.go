package organization_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

type mfaTeamListRepository struct {
	*policyOwner
	query        organization.Query
	beforeReturn func()
}

func (r *mfaTeamListRepository) Read(ctx context.Context, q organization.Query) (organization.View, error) {
	r.query = q
	view, err := r.policyOwner.Read(ctx, q)
	if r.beforeReturn != nil {
		r.beforeReturn()
	}
	return view, err
}

// Core admission only: the native composition proves genuine password/MFA
// completion and membership filtering against PostgreSQL.
func mfaTeamListFixture(t *testing.T) (*organization.MFAPasswordReader, organization.MFAPasswordListMyTeamsRequest, *policyClock, *mfaTeamListRepository, *recordingPolicy, *mfaOrganizationSessionReader) {
	t.Helper()
	_, listRequest, clock, owner, policy, reader := mfaOrganizationListFixture(t)
	owner.view.Actor.Role = organization.RoleMember
	owner.view.Teams = []organization.Team{{ID: "engineering", OrganizationID: "org", TenantID: listRequest.TenantID, Name: "Engineering", Version: 1}}
	repository := &mfaTeamListRepository{policyOwner: owner}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := organization.NewMFAPasswordReader(sessions, repository, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, Teams: organization.TeamConfig{Version: 1, MaximumTeams: 100, MaximumMembers: 100}, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	request := organization.MFAPasswordListMyTeamsRequest{TenantID: listRequest.TenantID, Credential: listRequest.Credential, OrganizationID: "org", Limit: 1, CorrelationID: "mfa-team-list"}
	return service, request, clock, repository, policy, reader
}

func TestMFAPasswordListMyTeamsUsesCurrentSelfAndExistingPage(t *testing.T) {
	s, request, _, owner, policy, sessions := mfaTeamListFixture(t)
	view, err := s.ListMyTeams(t.Context(), request)
	if err != nil || len(view.Teams) != 1 || view.Teams[0].ID != "engineering" || view.Actor.UserID != "actor" || view.Actor.Role != organization.RoleMember || view.NextTeamCursor != "" {
		t.Fatal("ordinary current member did not receive own team page", err)
	}
	if owner.query.Operation != organization.ListMyTeams || owner.query.ActorID != "actor" || owner.query.TenantID != request.TenantID || owner.query.OrganizationID != request.OrganizationID || owner.query.TeamID != "" || owner.query.Limit != request.Limit || sessions.reads != 2 || owner.reads != 2 || owner.writes != 0 {
		t.Fatal("exact self query, final admission or read-only contract changed")
	}
	if policy.last.Request.Action != authorization.Action(organization.ListMyTeams) || policy.last.Request.Subject.ID != "actor" || policy.last.Request.Resource.ID != "org" {
		t.Fatal("team listing did not use exact current-self operation policy")
	}
	owner.view.Teams = nil
	request.Cursor = "engineering"
	view, err = s.ListMyTeams(t.Context(), request)
	if err != nil || len(view.Teams) != 0 || owner.query.TeamCursor != request.Cursor {
		t.Fatal("exclusive existing team cursor was not preserved", err)
	}
}

func TestMFAPasswordListMyTeamsWithholdsWithdrawalAfterPolicy(t *testing.T) {
	for _, variant := range []string{"revoked-session", "factor-authority", "missing-factor", "expired", "original-freshness", "membership", "organization", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			s, request, clock, owner, policy, sessions := mfaTeamListFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			policy.beforeReturn = func() {
				switch variant {
				case "revoked-session":
					sessions.observation.Active = false
				case "factor-authority":
					vector, _ := sessions.observation.Current.Bindings()
					vector.Factor.Binding.Version++
					sessions.observation.Current, _ = session.NewAuthoritySnapshot(vector)
				case "missing-factor":
					removeMFAOrganizationSessionEvidence(t, sessions)
				case "expired":
					clock.now = clock.now.Add(2 * time.Hour)
				case "membership":
					owner.view.Actor.Active = false
				case "organization":
					owner.view.Organization.Version++
				case "canceled":
					cancel()
				}
			}
			if variant == "original-freshness" {
				owner.beforeReturn = func() {
					if owner.reads == 2 {
						clock.now = clock.now.Add(20 * time.Second)
					}
				}
			}
			want := organization.ErrForbidden
			if variant == "canceled" {
				want = context.Canceled
			}
			view, err := s.ListMyTeams(ctx, request)
			if !errors.Is(err, want) || !reflect.DeepEqual(view, organization.View{}) || owner.writes != 0 {
				t.Fatal("withdrawn current authority disclosed a team page", err)
			}
		})
	}
}

func TestMFAPasswordListMyTeamsRejectsInvalidAndNonMFAAdmission(t *testing.T) {
	for _, variant := range []string{"bearer", "empty-credential", "tenant", "organization", "limit-zero", "limit-over", "cursor", "correlation", "single-factor", "expired", "policy", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			s, request, clock, owner, policy, sessions := mfaTeamListFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := organization.ErrInvalidInput
			switch variant {
			case "bearer":
				token, _ := session.NewToken(32)
				request.Credential, _ = session.NewCredential(session.CredentialBearer, token)
				want = organization.ErrForbidden
			case "empty-credential":
				request.Credential = session.Credential{}
				want = organization.ErrForbidden
			case "tenant":
				request.TenantID = ""
			case "organization":
				request.OrganizationID = ""
			case "limit-zero":
				request.Limit = 0
			case "limit-over":
				request.Limit = 101
			case "cursor":
				request.Cursor = "invalid cursor"
			case "correlation":
				request.CorrelationID = ""
			case "single-factor":
				removeMFAOrganizationSessionEvidence(t, sessions)
				want = organization.ErrForbidden
			case "expired":
				clock.now = clock.now.Add(2 * time.Hour)
				want = organization.ErrForbidden
			case "policy":
				policy.outcome = authorization.Deny
				want = organization.ErrForbidden
			case "canceled":
				cancel()
				want = context.Canceled
			}
			view, err := s.ListMyTeams(ctx, request)
			if !errors.Is(err, want) || !reflect.DeepEqual(view, organization.View{}) || owner.writes != 0 {
				t.Fatal("invalid or unadmitted request disclosed teams", err)
			}
			if variant != "policy" && owner.reads != 0 {
				t.Fatal("invalid admission reached team storage")
			}
		})
	}
	var zero *organization.MFAPasswordReader
	if _, err := zero.ListMyTeams(t.Context(), organization.MFAPasswordListMyTeamsRequest{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil reader admitted listing", err)
	}
	s, request, _, _, _, _ := mfaTeamListFixture(t)
	if _, err := s.ListMyTeams(nil, request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context admitted listing", err)
	}
}

func TestMFAPasswordListMyTeamsRequestRedactsCredentialScope(t *testing.T) {
	r := organization.MFAPasswordListMyTeamsRequest{TenantID: "private-scope-marker", OrganizationID: "private-scope-marker", Cursor: "private-scope-marker", CorrelationID: "private-scope-marker"}
	if strings.Contains(fmt.Sprintf("%+v", r), "private-scope-marker") {
		t.Fatal("formatting disclosed credential scope")
	}
	if _, err := json.Marshal(r); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("serialization accepted runtime authority", err)
	}
	if _, err := r.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("text serialization accepted runtime authority", err)
	}
}

func TestBearerListMyTeamsRetainsCurrentSelfAdmission(t *testing.T) {
	s, authentication, _, owner, policy := policyFixture(t, organization.TeamConfig{Version: 1, MaximumTeams: 100, MaximumMembers: 100})
	owner.view.Actor.Role = organization.RoleMember
	owner.view.Teams = []organization.Team{{ID: "engineering", OrganizationID: "org", TenantID: authentication.TenantID, Name: "Engineering", Version: 1}}
	view, err := s.ListMyTeams(t.Context(), organization.TeamReadRequest{Authentication: authentication, OrganizationID: "org", Limit: 1, CorrelationID: "bearer-team-list"})
	if err != nil || len(view.Teams) != 1 || view.Teams[0].ID != "engineering" || view.Actor.UserID != "actor" || owner.reads != 2 || owner.writes != 0 || policy.last.Request.Action != authorization.Action(organization.ListMyTeams) {
		t.Fatal("existing bearer current-self listing changed", err)
	}
}
