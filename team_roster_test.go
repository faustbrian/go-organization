package organization_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// Core projection/authority decisions only, not native session or signup proof.
type rosterRepository struct {
	*policyOwner
	query       organization.TeamRosterQuery
	legacyQuery organization.Query
	calls       int
}

func (r *rosterRepository) Read(ctx context.Context, q organization.Query) (organization.View, error) {
	r.legacyQuery = q
	v, err := r.policyOwner.Read(ctx, q)
	v.TeamMembers = slices.Clone(v.TeamMembers)
	return v, err
}

func (r *rosterRepository) ReadTeamRoster(ctx context.Context, q organization.TeamRosterQuery) (organization.View, error) {
	r.query, r.calls = q, r.calls+1
	v, err := r.policyOwner.Read(ctx, organization.Query{Operation: organization.ListTeamMembers, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, TeamID: q.TeamID, TeamCursor: string(q.After), Limit: q.Limit})
	v.TeamMembers = slices.Clone(v.TeamMembers)
	return v, err
}

func rosterFixture(t *testing.T) (*organization.Service, organization.TeamRosterRequest, *rosterRepository, *recordingPolicy) {
	t.Helper()
	var repository *rosterRepository
	s, auth, _, owner, policy := policyFixtureRepository(t, organization.TeamConfig{Version: 1, MaximumTeams: 100, MaximumMembers: 1000, LifecycleVersion: 1}, organization.DomainConfig{}, func(_ *policyReader, owner *policyOwner) organization.Repository {
		repository = &rosterRepository{policyOwner: owner}
		return repository
	})
	owner.view.Team = organization.Team{ID: "team", OrganizationID: "org", TenantID: "tenant-a", Name: "Team", Version: 3}
	owner.view.TeamMembers = []organization.TeamMember{{TeamID: "team", OrganizationID: "org", TenantID: "tenant-a", UserID: "member-a", Version: 1, OrganizationMemberVersion: 1, Active: true}}
	owner.view.NextTeamCursor = "member-a"
	return s, organization.TeamRosterRequest{Authentication: auth, OrganizationID: "org", TeamID: "team", Limit: 1, CorrelationID: "team-roster"}, repository, policy
}

func TestTeamRosterReturnsActualCatalogMaximumWithScopedContinuation(t *testing.T) {
	s, request, repository, policy := rosterFixture(t)
	request.Limit = 200
	member := repository.view.TeamMembers[0]
	repository.view.TeamMembers = nil
	for n := range 200 {
		member.UserID = identity.UserID(fmt.Sprintf("member-%03d", n))
		repository.view.TeamMembers = append(repository.view.TeamMembers, member)
	}
	repository.view.NextTeamCursor = "member-199"
	first, err := s.ListTeamRoster(t.Context(), request)
	if err != nil || len(first.Members) != 200 || first.NextCursor == "" || len(first.NextCursor) > 512 || string(first.NextCursor) == repository.view.NextTeamCursor || repository.query.Limit != 200 || policy.last.Request.Action != authorization.Action(organization.ListTeamMembers) {
		t.Fatal("selected roster did not return a genuine200-entry bounded page under original operation policy", err)
	}
	request.Cursor = first.NextCursor
	member.UserID = "member-200"
	repository.view.TeamMembers, repository.view.NextTeamCursor = []organization.TeamMember{member}, ""
	if second, err := s.ListTeamRoster(t.Context(), request); err != nil || len(second.Members) != 1 || second.Members[0].UserID != "member-200" || repository.query.After != "member-199" || second.NextCursor != "" {
		t.Fatal("same-authority scoped roster did not resume native UserID order", err)
	}
}

func TestTeamRosterContinuationRejectsChangedScopeOrAuthority(t *testing.T) {
	for _, variant := range []string{"organization", "team", "organization-version", "team-version", "member-version", "authorization-version", "role", "policy"} {
		t.Run(variant, func(t *testing.T) {
			s, request, repository, policy := rosterFixture(t)
			first, err := s.ListTeamRoster(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			request.Cursor = first.NextCursor
			repository.view.TeamMembers[0].UserID, repository.view.NextTeamCursor = "member-b", ""
			switch variant {
			case "organization":
				request.OrganizationID = "other"
				repository.view.Organization.ID, repository.view.Actor.OrganizationID, repository.view.Team.OrganizationID, repository.view.TeamMembers[0].OrganizationID = "other", "other", "other", "other"
			case "team":
				request.TeamID, repository.view.Team.ID, repository.view.TeamMembers[0].TeamID = "other", "other", "other"
			case "organization-version":
				repository.view.Organization.Version++
			case "team-version":
				repository.view.Team.Version++
			case "member-version":
				repository.view.Actor.Version++
			case "authorization-version":
				repository.view.Actor.AuthorizationVersion++
			case "role":
				repository.view.Actor.Role = organization.RoleAdministrator
			case "policy":
				policy.outcome = authorization.Deny
			}
			if page, err := s.ListTeamRoster(t.Context(), request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
				t.Fatal("scoped roster reused a changed query or current authority")
			}
		})
	}
}

func TestTeamRosterWithholdsChangesDuringOriginalPolicyAdmission(t *testing.T) {
	for _, variant := range []string{"membership", "team", "deny", "error"} {
		s, request, repository, policy := rosterFixture(t)
		policy.beforeReturn = func() {
			switch variant {
			case "membership":
				repository.view.Actor.AuthorizationVersion++
			case "team":
				repository.view.Team.Version++
			case "deny":
				policy.outcome = authorization.Deny
			case "error":
				policy.err = errors.New("unavailable")
			}
		}
		if page, err := s.ListTeamRoster(t.Context(), request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("selected roster released authority changed by an external callback", variant)
		}
	}
}

func TestTeamRosterRejectsMalformedBoundsAndWithholdsNonmember(t *testing.T) {
	for _, variant := range []string{"zero", "excessive", "oversized-cursor", "raw-cursor", "nonmember", "foreign"} {
		s, request, repository, _ := rosterFixture(t)
		switch variant {
		case "zero":
			request.Limit = 0
		case "excessive":
			request.Limit = 201
		case "oversized-cursor":
			request.Cursor = organization.TeamRosterCursor(strings.Repeat("x", 513))
		case "raw-cursor":
			request.Cursor = "member-a"
		case "nonmember":
			repository.view.Actor.Active = false
		case "foreign":
			request.Authentication.TenantID = "foreign"
		}
		if page, err := s.ListTeamRoster(t.Context(), request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("invalid or non-authoritative scoped roster returned metadata", variant)
		}
	}
}

func TestTeamRosterDoesNotChangeLegacyRawReader(t *testing.T) {
	s, request, repository, _ := rosterFixture(t)
	const imported = "team-roster-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	repository.view.TeamMembers[0].UserID, repository.view.NextTeamCursor = "zz-member", "zz-member"
	raw := organization.TeamReadRequest{Authentication: request.Authentication, OrganizationID: request.OrganizationID, TeamID: request.TeamID, Cursor: imported, Limit: 1, CorrelationID: "legacy-roster"}
	page, err := s.ListTeamMembers(t.Context(), raw)
	if err != nil || len(page.TeamMembers) != 1 || page.NextTeamCursor != "zz-member" || repository.legacyQuery.TeamCursor != imported || repository.calls != 0 {
		t.Fatal("selected API changed legacy raw ID custody or repository ownership", err)
	}
	raw.Limit = 200
	if _, err := s.ListTeamMembers(t.Context(), raw); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("selected200 ceiling widened legacy raw100 contract", err)
	}
}

func FuzzTeamRosterCursorBounds(f *testing.F) {
	for _, cursor := range []string{"", "member-a", "team-roster-v1: invalid", "team-roster-v1: AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ", strings.Repeat("x", 513)} {
		f.Add(cursor)
	}
	f.Fuzz(func(t *testing.T, cursor string) {
		s, request, _, _ := rosterFixture(t)
		request.Cursor = organization.TeamRosterCursor(cursor)
		page, err := s.ListTeamRoster(t.Context(), request)
		if len(cursor) > 512 && !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("oversized roster locator did not fail typed input validation")
		}
		if err != nil && (len(page.Members) != 0 || page.NextCursor != "") {
			t.Fatal("invalid roster locator disclosed a partial page")
		}
	})
}
