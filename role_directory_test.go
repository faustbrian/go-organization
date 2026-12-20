package organization_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	organization "github.com/faustbrian/go-organization"
)

// Core typed projection only, not native session or signup proof.
type roleDirectoryRepository struct {
	*policyOwner
	query organization.RoleDirectoryQuery
}

func (r *roleDirectoryRepository) ReadRoleDirectory(_ context.Context, q organization.RoleDirectoryQuery) (organization.View, error) {
	r.query = q
	v := r.view
	v.DynamicRoles = slices.Clone(v.DynamicRoles)
	if !q.Dynamic {
		v.DynamicRoles = nil
	}
	return v, nil
}
func (r *roleDirectoryRepository) Read(_ context.Context, q organization.Query) (organization.View, error) {
	v := r.view
	v.DynamicRoles, v.NextRoleCursor = nil, ""
	if q.Operation == organization.Get {
		return v, nil
	}
	for _, role := range r.view.DynamicRoles {
		if string(role.ID) <= q.RoleCursor {
			continue
		}
		if len(v.DynamicRoles) == int(q.Limit) {
			v.NextRoleCursor = string(v.DynamicRoles[len(v.DynamicRoles)-1].ID)
			break
		}
		v.DynamicRoles = append(v.DynamicRoles, role)
	}
	return v, nil
}
func roleDirectoryFixture(t *testing.T, enabled bool) (*organization.Service, organization.RoleDirectoryRequest, *roleDirectoryRepository, *recordingPolicy) {
	t.Helper()
	var repository *roleDirectoryRepository
	config := organization.DynamicRoleConfig{}
	if enabled {
		config = organization.DynamicRoleConfig{Version: 1, MaximumRoles: 100, Catalog: []organization.Permission{{ID: "read", Action: "document.read", ResourceType: "document"}}}
	}
	s, auth, _, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(_ *policyReader, owner *policyOwner) organization.Repository {
		repository = &roleDirectoryRepository{policyOwner: owner}
		return repository
	}, config)
	owner.view.Actor.Role = organization.RoleOwner
	if enabled {
		for n := range 100 {
			owner.view.DynamicRoles = append(owner.view.DynamicRoles, organization.DynamicRole{ID: organization.ID(fmt.Sprintf("role-%03d", n)), OrganizationID: "org", TenantID: "tenant-a", Name: strings.Repeat("x", 256), Version: 1, Statements: []organization.RoleStatement{{PermissionID: "read", ResourceID: "one", Effect: authorization.Allow}, {PermissionID: "read", ResourceID: "two", Effect: authorization.Deny}}})
		}
	}
	return s, organization.RoleDirectoryRequest{Authentication: auth, OrganizationID: "org", Limit: 200, CorrelationID: "role-directory"}, repository, policy
}
func TestRoleDirectoryPreservesStaticIdentityAndExactDynamicStatements(t *testing.T) {
	s, request, repository, policy := roleDirectoryFixture(t, true)
	page, err := s.ListRoleDirectory(t.Context(), request)
	if err != nil || len(page.Roles) != 103 || page.NextCursor != "" || page.OrganizationVersion != 7 || page.PolicyID == "" || page.PolicyVersion != 1 || policy.last.Request.Action != authorization.Action(organization.ListDynamicRoles) {
		t.Fatal("complete static/dynamic catalog projection missing", err)
	}
	for index, role := range []organization.Role{organization.RoleAdministrator, organization.RoleMember, organization.RoleOwner} {
		entry := page.Roles[index]
		static, ok := entry.Static()
		if !ok || entry.Kind() != organization.RoleDirectoryStatic || static.Role != role || static.TenantID != "tenant-a" || static.OrganizationID != "org" || static.PolicyID != page.PolicyID || static.PolicyVersion != page.PolicyVersion {
			t.Fatal("static descriptor invented a stored identity/version or wrong scope")
		}
		if _, ok := entry.Dynamic(); ok {
			t.Fatal("static descriptor also claimed dynamic provenance")
		}
	}
	entry := page.Roles[3]
	dynamic, ok := entry.Dynamic()
	if !ok || entry.Kind() != organization.RoleDirectoryDynamic || dynamic.ID != "role-000" || len(dynamic.Name) != 256 || !reflect.DeepEqual(dynamic.Statements, repository.view.DynamicRoles[0].Statements) {
		t.Fatal("dynamic record lost exact resource/effect/name/version", dynamic)
	}
	dynamic.Statements[0].Effect = authorization.Deny
	if again, _ := entry.Dynamic(); again.Statements[0].Effect != authorization.Allow {
		t.Fatal("getter aliases immutable role entry")
	}
	repository.view.DynamicRoles[0].Statements[0].ResourceID = "changed"
	if again, _ := entry.Dynamic(); again.Statements[0].ResourceID != "one" {
		t.Fatal("entry aliases original owner role statement")
	}
	wire, err := json.Marshal(entry)
	if err != nil || strings.Contains(string(wire), "StatementIDs") || !strings.Contains(string(wire), "ResourceID") {
		t.Fatal("serialized projection invented statement IDs or lost resource scope", err)
	}
}
func TestRoleDirectoryContinuationCrossesKindBoundaryAndBindsCurrentAuthority(t *testing.T) {
	s, request, _, _ := roleDirectoryFixture(t, true)
	request.Limit = 2
	first, err := s.ListRoleDirectory(t.Context(), request)
	if err != nil || len(first.Roles) != 2 || first.NextCursor == "" || len(first.NextCursor) > 512 {
		t.Fatal(err)
	}
	request.Cursor = first.NextCursor
	second, err := s.ListRoleDirectory(t.Context(), request)
	if err != nil || len(second.Roles) != 2 || second.Roles[0].Kind() != organization.RoleDirectoryStatic || second.Roles[1].Kind() != organization.RoleDirectoryDynamic || second.NextCursor == "" {
		t.Fatal("cursor lost static/dynamic kind boundary", err)
	}
	if role, _ := second.Roles[0].Static(); role.Role != organization.RoleOwner {
		t.Fatal("static lexical order changed")
	}
	if role, _ := second.Roles[1].Dynamic(); role.ID != "role-000" {
		t.Fatal("dynamic bytewise order changed")
	}
	request.Cursor = second.NextCursor
	third, err := s.ListRoleDirectory(t.Context(), request)
	if err != nil || len(third.Roles) != 2 || third.Roles[0].Kind() != organization.RoleDirectoryDynamic {
		t.Fatal("kind-tagged dynamic continuation failed", err)
	}
	if role, _ := third.Roles[0].Dynamic(); role.ID != "role-001" {
		t.Fatal("dynamic continuation repeated or skipped the prior row")
	}
	for _, malformed := range []organization.RoleDirectoryCursor{first.NextCursor + "=", first.NextCursor[:len(first.NextCursor)-1], "role-directory-v1: "} {
		changed := request
		changed.Cursor = malformed
		if page, err := s.ListRoleDirectory(t.Context(), changed); !errors.Is(err, organization.ErrInvalidInput) || len(page.Roles) != 0 {
			t.Fatal("noncanonical/truncated locator released roles", err)
		}
	}
	for _, variant := range []string{"org", "tenant", "org-version", "member-version", "authorization", "role", "removed", "policy"} {
		t.Run(variant, func(t *testing.T) {
			s, r, repo, policy := roleDirectoryFixture(t, true)
			r.Limit = 1
			first, err := s.ListRoleDirectory(t.Context(), r)
			if err != nil {
				t.Fatal(err)
			}
			r.Cursor = first.NextCursor
			switch variant {
			case "org":
				r.OrganizationID = "other"
			case "tenant":
				r.Authentication.TenantID = "foreign"
			case "org-version":
				repo.view.Organization.Version++
			case "member-version":
				repo.view.Actor.Version++
			case "authorization":
				repo.view.Actor.AuthorizationVersion++
			case "role":
				repo.view.Actor.Role = organization.RoleAdministrator
			case "removed":
				repo.view.Actor.Active = false
			case "policy":
				policy.outcome = authorization.Deny
			}
			if p, err := s.ListRoleDirectory(t.Context(), r); err == nil || len(p.Roles) != 0 || p.NextCursor != "" || p.PolicyVersion != 0 {
				t.Fatal("directory continuation crossed current authority", variant, err)
			}
		})
	}
}
func TestRoleDirectoryStaticOnlyAndPolicyRevalidation(t *testing.T) {
	s, request, repository, _ := roleDirectoryFixture(t, false)
	page, err := s.ListRoleDirectory(t.Context(), request)
	if err != nil || len(page.Roles) != 3 || page.NextCursor != "" || repository.query.Dynamic {
		t.Fatal("static-only directory required dynamic history or lost identity", err)
	}
	for _, variant := range []string{"member", "org-during-policy", "member-during-policy", "deny"} {
		s, r, repo, policy := roleDirectoryFixture(t, true)
		if variant == "member" {
			repo.view.Actor.Role = organization.RoleMember
		} else {
			policy.beforeReturn = func() {
				switch variant {
				case "org-during-policy":
					repo.view.Organization.Version++
				case "member-during-policy":
					repo.view.Actor.Active = false
				case "deny":
					policy.outcome = authorization.Deny
				}
			}
		}
		if p, err := s.ListRoleDirectory(t.Context(), r); err == nil || len(p.Roles) != 0 || p.PolicyVersion != 0 {
			t.Fatal("nonmanager/changed policy released role statements", variant, err)
		}
	}
}
func TestRoleDirectoryRetainsLegacyDynamicAPIAndRawIDs(t *testing.T) {
	s, request, repo, _ := roleDirectoryFixture(t, true)
	const imported = "role-directory-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	role := repo.view.DynamicRoles[0]
	role.ID = imported
	repo.view.DynamicRoles = []organization.DynamicRole{role}
	role.ID = "zz-role"
	repo.view.DynamicRoles = append(repo.view.DynamicRoles, role)
	raw := organization.DynamicRoleReadRequest{Authentication: request.Authentication, OrganizationID: "org", Limit: 1, CorrelationID: "raw-roles"}
	first, err := s.ListDynamicRoles(t.Context(), raw)
	if err != nil || first.NextRoleCursor != imported {
		t.Fatal("legacy dynamic cursor changed", err)
	}
	raw.Cursor = first.NextRoleCursor
	if next, err := s.ListDynamicRoles(t.Context(), raw); err != nil || len(next.DynamicRoles) != 1 || next.DynamicRoles[0].ID != "zz-role" || next.NextRoleCursor != "" {
		t.Fatal("legacy imported role ID reinterpreted", err)
	}
	raw.Limit = 200
	if _, err := s.ListDynamicRoles(t.Context(), raw); err == nil {
		t.Fatal("directory widened old dynamic100 ceiling")
	}
}

func TestRoleDirectoryRejectsInvalidRequestAndPersistedStatements(t *testing.T) {
	for _, variant := range []string{"zero-limit", "over-limit", "oversized-cursor", "malformed-cursor", "unknown-permission", "duplicate-role", "foreign-role", "missing-version", "partial-directory"} {
		t.Run(variant, func(t *testing.T) {
			s, r, repo, _ := roleDirectoryFixture(t, true)
			invalidRequest := false
			switch variant {
			case "zero-limit":
				r.Limit, invalidRequest = 0, true
			case "over-limit":
				r.Limit, invalidRequest = 201, true
			case "oversized-cursor":
				r.Cursor, invalidRequest = organization.RoleDirectoryCursor(strings.Repeat("x", 513)), true
			case "malformed-cursor":
				r.Cursor, invalidRequest = "role-directory-v1: invalid", true
			case "unknown-permission":
				repo.view.DynamicRoles[0].Statements[0].PermissionID = "unregistered"
			case "duplicate-role":
				repo.view.DynamicRoles[1].ID = repo.view.DynamicRoles[0].ID
			case "foreign-role":
				repo.view.DynamicRoles[0].TenantID = "foreign"
			case "missing-version":
				repo.view.DynamicRoles[0].Version = 0
			case "partial-directory":
				repo.view.NextRoleCursor = "next"
			}
			page, err := s.ListRoleDirectory(t.Context(), r)
			if err == nil || len(page.Roles) != 0 || page.NextCursor != "" || page.PolicyVersion != 0 {
				t.Fatal("invalid request/owner projection returned role metadata", err)
			}
			if invalidRequest && !errors.Is(err, organization.ErrInvalidInput) {
				t.Fatal("malformed request lost bounded input classification", err)
			}
		})
	}
}

func FuzzRoleDirectoryCursorBounds(f *testing.F) {
	for _, cursor := range []string{"", "owner", "role-directory-v1: invalid", strings.Repeat("x", 513)} {
		f.Add(cursor)
	}
	f.Fuzz(func(t *testing.T, cursor string) {
		s, r, _, _ := roleDirectoryFixture(t, false)
		r.Cursor = organization.RoleDirectoryCursor(cursor)
		p, err := s.ListRoleDirectory(t.Context(), r)
		if len(cursor) > 512 && !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("oversized cursor accepted")
		}
		if err != nil && (len(p.Roles) != 0 || p.PolicyVersion != 0 || p.NextCursor != "") {
			t.Fatal("failed cursor disclosed partial role metadata")
		}
	})
}
