package organization_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// Core projection/authority fixture only; genuine native/Reference tests prove
// actual storage, session, membership and signup boundaries separately.
type memberDirectoryRepository struct {
	*policyOwner
	query         organization.MemberDirectoryQuery
	legacy        organization.Query
	selectedReads int
	clock         *policyClock
}

func (r *memberDirectoryRepository) page(after identity.UserID, limit uint32, search string) organization.View {
	v := r.view
	v.Members, v.NextCursor = nil, ""
	for _, member := range r.view.Members {
		if member.UserID <= after || !strings.Contains(string(member.UserID), search) {
			continue
		}
		if len(v.Members) == int(limit) {
			v.NextCursor = v.Members[len(v.Members)-1].UserID
			break
		}
		v.Members = append(v.Members, member)
	}
	return v
}
func (r *memberDirectoryRepository) Read(_ context.Context, q organization.Query) (organization.View, error) {
	r.legacy = q
	return r.page(q.Cursor, q.Limit, q.Search), nil
}
func (r *memberDirectoryRepository) ReadMemberDirectory(_ context.Context, q organization.MemberDirectoryQuery) (organization.View, error) {
	r.query, r.selectedReads = q, r.selectedReads+1
	return r.page(q.After, q.Limit, ""), nil
}

func memberDirectoryFixture(t *testing.T) (*organization.Service, organization.MemberDirectoryRequest, *memberDirectoryRepository, *recordingPolicy) {
	t.Helper()
	var repository *memberDirectoryRepository
	s, auth, clock, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(_ *policyReader, owner *policyOwner) organization.Repository {
		repository = &memberDirectoryRepository{policyOwner: owner}
		return repository
	})
	repository.clock = clock
	owner.view.Actor.Role = organization.RoleMember
	for n := range 201 {
		owner.view.Members = append(owner.view.Members, organization.Member{UserID: identity.UserID(fmt.Sprintf("member-%03d", n)), OrganizationID: "org", TenantID: "tenant-a", Role: organization.RoleMember, Version: 1, AuthorizationVersion: 1, Active: true})
	}
	return s, organization.MemberDirectoryRequest{Authentication: auth, OrganizationID: "org", Limit: 200, CorrelationID: "member-directory"}, repository, policy
}

func TestMemberDirectoryReturnsActualMaximumAndOwnedScopedContinuation(t *testing.T) {
	s, request, repository, policy := memberDirectoryFixture(t)
	first, err := s.ListMemberDirectory(t.Context(), request)
	if err != nil || len(first.Members) != 200 || first.Members[0].UserID != "member-000" || first.Members[199].UserID != "member-199" || first.NextCursor == "" || len(first.NextCursor) > 512 || string(first.NextCursor) == "member-199" || repository.query.Limit != 200 || policy.last.Request.Action != authorization.Action(organization.ListMembers) {
		t.Fatal("selected unfiltered member.list did not return catalog200 under current member policy", err)
	}
	wrong := request
	wrong.Cursor = organization.MemberDirectoryCursor(strings.Replace(string(first.NextCursor), "member-directory-v1: ", "member-search-v1: ", 1))
	if page, err := s.ListMemberDirectory(t.Context(), wrong); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("unfiltered member directory accepted search operation framing", err)
	}
	first.Members[0].Role = organization.RoleOwner
	if repository.view.Members[0].Role != organization.RoleMember {
		t.Fatal("member page aliases trusted storage")
	}
	request.Cursor = first.NextCursor
	if second, err := s.ListMemberDirectory(t.Context(), request); err != nil || len(second.Members) != 1 || second.Members[0].UserID != "member-200" || second.NextCursor != "" || repository.query.After != "member-199" {
		t.Fatal("same-authority member continuation lost native order/EOF", err)
	}
	repository.view.Members = nil
	request.Cursor = ""
	if empty, err := s.ListMemberDirectory(t.Context(), request); err != nil || len(empty.Members) != 0 || empty.NextCursor != "" {
		t.Fatal("empty member directory not explicit", err)
	}
}

func TestMemberDirectoryWithholdsChangedCurrentScopeAndAuthority(t *testing.T) {
	for _, variant := range []string{"organization", "tenant", "organization-version", "member-version", "authorization-version", "role", "removed", "policy"} {
		t.Run(variant, func(t *testing.T) {
			s, request, repository, policy := memberDirectoryFixture(t)
			first, err := s.ListMemberDirectory(t.Context(), request)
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
			case "member-version":
				repository.view.Actor.Version++
			case "authorization-version":
				repository.view.Actor.AuthorizationVersion++
			case "role":
				repository.view.Actor.Role = organization.RoleAdministrator
			case "removed":
				repository.view.Actor.Active = false
			case "policy":
				policy.outcome = authorization.Deny
			}
			if page, err := s.ListMemberDirectory(t.Context(), request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
				t.Fatal("member continuation crossed current scope or authority", variant, err)
			}
		})
	}
}

func TestMemberDirectoryWithholdsChangesDuringOriginalPolicyAdmission(t *testing.T) {
	for _, variant := range []string{"organization", "member", "deny", "error", "expired"} {
		s, request, repository, policy := memberDirectoryFixture(t)
		policy.beforeReturn = func() {
			switch variant {
			case "organization":
				repository.view.Organization.Version++
			case "member":
				repository.view.Actor.Active = false
			case "deny":
				policy.outcome = authorization.Deny
			case "error":
				policy.err = errors.New("unavailable")
			case "expired":
				repository.clock.now = repository.clock.now.Add(20 * time.Second)
			}
		}
		if page, err := s.ListMemberDirectory(t.Context(), request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("policy conferred a lease across changed metadata/original deadline", variant, err)
		}
	}
}

func TestMemberDirectoryPreservesLegacyRawAndExistingSearchPaging(t *testing.T) {
	s, request, repository, _ := memberDirectoryFixture(t)
	const imported = "member-directory-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	member := repository.view.Members[0]
	member.UserID = imported
	repository.view.Members = []organization.Member{member}
	member.UserID = "zz-member"
	repository.view.Members = append(repository.view.Members, member)
	raw := organization.ReadRequest{Authentication: request.Authentication, OrganizationID: request.OrganizationID, Limit: 1, CorrelationID: "legacy-directory"}
	first, err := s.ListMembers(t.Context(), raw)
	if err != nil || len(first.Members) != 1 || first.NextCursor != imported {
		t.Fatal("legacy raw imported UserID was not returned literally", err)
	}
	raw.Cursor = first.NextCursor
	if second, err := s.ListMembers(t.Context(), raw); err != nil || len(second.Members) != 1 || second.Members[0].UserID != "zz-member" || second.NextCursor != "" || repository.legacy.Cursor != imported || repository.selectedReads != 0 {
		t.Fatal("legacy member cursor was reinterpreted", err)
	}
	raw.Cursor, raw.Limit = "", 200
	if _, err := s.ListMembers(t.Context(), raw); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("selected directory widened raw100", err)
	}
	raw.Search = "member-"
	member.UserID = "member-found"
	repository.view.Members = []organization.Member{member}
	if found, err := s.ListMembers(t.Context(), raw); err != nil || len(found.Members) != 1 || found.Members[0].UserID != "member-found" || repository.legacy.Search != "member-" || repository.selectedReads != 0 {
		t.Fatal("selected directory changed existing scoped search200 path", err)
	}
}

func TestMemberDirectoryRejectsInvalidBoundsAndRawLocators(t *testing.T) {
	for _, variant := range []string{"zero", "excessive", "oversized", "raw", "malformed"} {
		s, request, _, _ := memberDirectoryFixture(t)
		switch variant {
		case "zero":
			request.Limit = 0
		case "excessive":
			request.Limit = 201
		case "oversized":
			request.Cursor = organization.MemberDirectoryCursor(strings.Repeat("x", 513))
		case "raw":
			request.Cursor = "member-directory-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
		case "malformed":
			request.Cursor = "member-directory-v1: invalid"
		}
		if page, err := s.ListMemberDirectory(t.Context(), request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("invalid selected member input returned metadata", variant, err)
		}
	}
}

func FuzzMemberDirectoryCursorBounds(f *testing.F) {
	for _, cursor := range []string{"", "member-a", "member-directory-v1: invalid", "member-directory-v1: AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ", strings.Repeat("x", 513)} {
		f.Add(cursor)
	}
	f.Fuzz(func(t *testing.T, cursor string) {
		s, request, _, _ := memberDirectoryFixture(t)
		request.Cursor = organization.MemberDirectoryCursor(cursor)
		page, err := s.ListMemberDirectory(t.Context(), request)
		if len(cursor) > 512 && !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("oversized locator did not fail typed input validation")
		}
		if err != nil && (len(page.Members) != 0 || page.NextCursor != "") {
			t.Fatal("failed locator leaked partial member metadata")
		}
	})
}
