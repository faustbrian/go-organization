package organization_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	organization "github.com/faustbrian/go-organization"
)

// Core projection/authority fixture only; native PG and Reference prove the
// actual storage/session/signup boundaries separately.
type directoryRepository struct {
	*policyOwner
	query         organization.TeamDirectoryQuery
	legacy        organization.Query
	selectedReads int
}

func (r *directoryRepository) page(after string, limit uint32) organization.View {
	v := r.view
	v.Teams, v.NextTeamCursor = nil, ""
	for _, team := range r.view.Teams {
		if string(team.ID) <= after {
			continue
		}
		if len(v.Teams) == int(limit) {
			v.NextTeamCursor = string(v.Teams[len(v.Teams)-1].ID)
			break
		}
		v.Teams = append(v.Teams, team)
	}
	return v
}

func (r *directoryRepository) Read(_ context.Context, q organization.Query) (organization.View, error) {
	r.legacy = q
	return r.page(q.TeamCursor, q.Limit), nil
}

func (r *directoryRepository) ReadTeamDirectory(_ context.Context, q organization.TeamDirectoryQuery) (organization.View, error) {
	r.query, r.selectedReads = q, r.selectedReads+1
	return r.page(string(q.After), q.Limit), nil
}

func directoryFixture(t *testing.T) (*organization.Service, organization.TeamDirectoryRequest, *directoryRepository, *recordingPolicy) {
	t.Helper()
	var repository *directoryRepository
	s, auth, _, owner, policy := policyFixtureRepository(t, organization.TeamConfig{Version: 1, MaximumTeams: 1000, MaximumMembers: 1000, LifecycleVersion: 1}, organization.DomainConfig{}, func(_ *policyReader, owner *policyOwner) organization.Repository {
		repository = &directoryRepository{policyOwner: owner}
		return repository
	})
	owner.view.Actor.Role = organization.RoleOwner
	for n := range 201 {
		owner.view.Teams = append(owner.view.Teams, organization.Team{ID: organization.ID(fmt.Sprintf("team-%03d", n)), OrganizationID: "org", TenantID: "tenant-a", Name: "Team", Version: 1})
	}
	return s, organization.TeamDirectoryRequest{Authentication: auth, OrganizationID: "org", Limit: 200, CorrelationID: "team-directory"}, repository, policy
}

func TestTeamDirectoryReturnsActualMaximumAndOwnedScopedContinuation(t *testing.T) {
	s, request, repository, policy := directoryFixture(t)
	first, err := s.ListTeamDirectory(t.Context(), request)
	if err != nil || len(first.Teams) != 200 || first.Teams[0].ID != "team-000" || first.Teams[199].ID != "team-199" || first.NextCursor == "" || len(first.NextCursor) > 512 || string(first.NextCursor) == "team-199" || repository.query.Limit != 200 || policy.last.Request.Action != authorization.Action(organization.ListTeams) {
		t.Fatal("selected team.list did not return the catalog200 page under its original operation policy", err)
	}
	first.Teams[0].Name = "changed by caller"
	if repository.view.Teams[0].Name != "Team" {
		t.Fatal("directory page aliases trusted owner storage")
	}
	request.Cursor = first.NextCursor
	second, err := s.ListTeamDirectory(t.Context(), request)
	if err != nil || len(second.Teams) != 1 || second.Teams[0].ID != "team-200" || second.NextCursor != "" || repository.query.After != "team-199" {
		t.Fatal("same-authority continuation lost native TeamID ordering or EOF", err)
	}
	repository.view.Teams = nil
	request.Cursor = ""
	if empty, err := s.ListTeamDirectory(t.Context(), request); err != nil || len(empty.Teams) != 0 || empty.NextCursor != "" {
		t.Fatal("empty current team directory was not explicit", err)
	}
}

func TestTeamDirectoryWithholdsChangedCurrentScopeAndAuthority(t *testing.T) {
	for _, variant := range []string{"organization", "tenant", "organization-version", "membership-version", "authorization-version", "administrator", "member", "removed", "policy"} {
		t.Run(variant, func(t *testing.T) {
			s, request, repository, policy := directoryFixture(t)
			first, err := s.ListTeamDirectory(t.Context(), request)
			if err != nil {
				t.Fatal(err)
			}
			request.Cursor = first.NextCursor
			switch variant {
			case "organization":
				request.OrganizationID = "other"
			case "tenant":
				request.Authentication.TenantID = "foreign"
			case "organization-version":
				repository.view.Organization.Version++
			case "membership-version":
				repository.view.Actor.Version++
			case "authorization-version":
				repository.view.Actor.AuthorizationVersion++
			case "administrator":
				repository.view.Actor.Role = organization.RoleAdministrator
			case "member":
				repository.view.Actor.Role = organization.RoleMember
			case "removed":
				repository.view.Actor.Active = false
			case "policy":
				policy.outcome = authorization.Deny
			}
			if page, err := s.ListTeamDirectory(t.Context(), request); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
				t.Fatal("old directory continuation crossed current scope or authority", variant)
			}
		})
	}
}

func TestTeamDirectoryWithholdsChangesDuringOriginalPolicyAdmission(t *testing.T) {
	for _, variant := range []string{"organization", "membership", "deny", "error"} {
		s, request, repository, policy := directoryFixture(t)
		policy.beforeReturn = func() {
			switch variant {
			case "organization":
				repository.view.Organization.Version++
			case "membership":
				repository.view.Actor.AuthorizationVersion++
			case "deny":
				policy.outcome = authorization.Deny
			case "error":
				policy.err = errors.New("unavailable")
			}
		}
		if page, err := s.ListTeamDirectory(t.Context(), request); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
			t.Fatal("policy callback conferred a lease across changed authority", variant)
		}
	}
}

func TestTeamDirectoryPreservesLegacyRawIDsAnd100Ceiling(t *testing.T) {
	s, request, repository, _ := directoryFixture(t)
	const imported = "team-list-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	team := repository.view.Teams[0]
	team.ID = imported
	repository.view.Teams = []organization.Team{team}
	team.ID = "zz-team"
	repository.view.Teams = append(repository.view.Teams, team)
	raw := organization.TeamReadRequest{Authentication: request.Authentication, OrganizationID: request.OrganizationID, Limit: 1, CorrelationID: "legacy-directory"}
	first, err := s.ListTeams(t.Context(), raw)
	if err != nil || len(first.Teams) != 1 || first.NextTeamCursor != imported {
		t.Fatal("legacy raw imported TeamID was not returned unchanged", err)
	}
	raw.Cursor = first.NextTeamCursor
	if second, err := s.ListTeams(t.Context(), raw); err != nil || len(second.Teams) != 1 || second.Teams[0].ID != "zz-team" || second.NextTeamCursor != "" || repository.legacy.TeamCursor != imported || repository.selectedReads != 0 {
		t.Fatal("legacy raw continuation was reinterpreted", err)
	}
	raw.Limit = 200
	if _, err := s.ListTeams(t.Context(), raw); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("selected team directory widened legacy100 API", err)
	}
}

func TestTeamDirectoryRejectsInvalidBoundsAndRawLocators(t *testing.T) {
	for _, variant := range []string{"zero", "excessive", "oversized", "raw", "malformed"} {
		s, request, _, _ := directoryFixture(t)
		switch variant {
		case "zero":
			request.Limit = 0
		case "excessive":
			request.Limit = 201
		case "oversized":
			request.Cursor = organization.TeamDirectoryCursor(strings.Repeat("x", 513))
		case "raw":
			request.Cursor = "team-list-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
		case "malformed":
			request.Cursor = "team-list-v1: invalid"
		}
		if page, err := s.ListTeamDirectory(t.Context(), request); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
			t.Fatal("invalid selected directory input returned a page", variant)
		}
	}
}

func FuzzTeamDirectoryCursorBounds(f *testing.F) {
	for _, cursor := range []string{"", "team-a", "team-list-v1: invalid", "team-list-v1: AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ", strings.Repeat("x", 513)} {
		f.Add(cursor)
	}
	f.Fuzz(func(t *testing.T, cursor string) {
		s, request, _, _ := directoryFixture(t)
		request.Cursor = organization.TeamDirectoryCursor(cursor)
		page, err := s.ListTeamDirectory(t.Context(), request)
		if len(cursor) > 512 && !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("oversized locator did not fail typed input validation")
		}
		if err != nil && (len(page.Teams) != 0 || page.NextCursor != "") {
			t.Fatal("failed locator leaked a partial directory")
		}
	})
}
