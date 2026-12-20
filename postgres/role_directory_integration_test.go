//go:build integration

package postgres_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type roleDirectoryPolicy struct{ deny atomic.Bool }

func (p *roleDirectoryPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == authorization.Action(organization.ListDynamicRoles) && p.deny.Load() {
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return (fixturePolicy{}).Decide(ctx, c)
}

// Native identity/session commands establish authority. Two original role
// writes plus98 controlled structural rows prove the retained100-role bound;
// the Reference test separately proves human signup/signin composition.
func roleDirectoryNativeFixture(t *testing.T) (*orgFixture, *organizationpg.Service, *roleDirectoryPolicy) {
	t.Helper()
	f := newOrgFixture(t, organizationpg.DynamicRoleMigrationSource{Version: 305})
	f.dynamicRoles = customRoleConfig()
	f.dynamicRoles.MaximumRoles = 100
	f.compose(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleAdministrator, 1)
	f.add(t, "org-test-basic", "second", organization.RoleMember, 2)
	f.create(t, "org-test-scope")
	const imported = "role-directory-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	for index, id := range []organization.ID{imported, "zz-role"} {
		r := dynamicRoleRequest(t, f, uint64(3+index))
		r.RoleID, r.Name = id, strings.Repeat("x", 256)
		r.Statements = []organization.RoleStatement{{PermissionID: "document-read", ResourceID: "one", Effect: authorization.Allow}, {PermissionID: "document-read", ResourceID: "two", Effect: authorization.Deny}}
		p, err := f.service.PrepareCreateDynamicRole(f.ctx, r, "127.0.0.1")
		commitRole(t, f, p, err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements) SELECT 'org-test-basic',$1,'role-'||lpad(n::text,3,'0'),'Structural',1,'active','[{"PermissionID":"document-read","ResourceID":"one","Effect":1}]' FROM generate_series(0,97) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	binding := roleBindingRequest(t, f, 5)
	binding.RoleID, binding.UserID = imported, "second"
	p, err := f.service.PrepareAssignDynamicRole(f.ctx, binding, "127.0.0.1")
	commitRole(t, f, p, err)
	policy := new(roleDirectoryPolicy)
	c := f.configuration
	c.Authorization = policy
	service, err := organizationpg.NewService(f.participant, c)
	if err != nil {
		t.Fatal(err)
	}
	return f, service, policy
}

func TestRoleDirectoryNativeExactProvenanceAndCurrentAuthority(t *testing.T) {
	f, service, policy := roleDirectoryNativeFixture(t)
	const imported = "role-directory-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	r := organization.RoleDirectoryRequest{Authentication: f.auth("org-test-basic", "owner"), OrganizationID: metadataOrganization, Limit: 200, CorrelationID: "role-directory"}
	page, err := service.ListRoleDirectory(f.ctx, r)
	if err != nil || len(page.Roles) != 103 || page.NextCursor != "" || page.OrganizationVersion != 6 || page.PolicyID != f.configuration.Core.PolicyID || page.PolicyVersion != f.configuration.Core.PolicyVersion {
		t.Fatal("native static3 plus actual dynamic100 projection", err)
	}
	for index, want := range []organization.Role{organization.RoleAdministrator, organization.RoleMember, organization.RoleOwner} {
		static, ok := page.Roles[index].Static()
		if !ok || static.Role != want || static.TenantID != "org-test-basic" || static.OrganizationID != metadataOrganization || static.PolicyVersion != page.PolicyVersion {
			t.Fatal("static policy identity was replaced with persisted-role identity")
		}
	}
	dynamic, ok := page.Roles[101].Dynamic()
	if !ok || dynamic.ID != imported || len(dynamic.Name) != 256 || len(dynamic.Statements) != 2 || dynamic.Statements[0].ResourceID != "one" || dynamic.Statements[0].Effect != authorization.Allow || dynamic.Statements[1].ResourceID != "two" || dynamic.Statements[1].Effect != authorization.Deny {
		t.Fatal("exact native resource/effect role snapshot lost")
	}
	r.Limit = 2
	first, err := service.ListRoleDirectory(f.ctx, r)
	if err != nil || len(first.Roles) != 2 || first.NextCursor == "" || len(first.NextCursor) > 512 {
		t.Fatal("kind-tagged continuation missing", err)
	}
	r.Cursor = first.NextCursor
	if next, err := service.ListRoleDirectory(f.ctx, r); err != nil || len(next.Roles) != 2 || next.Roles[0].Kind() != organization.RoleDirectoryStatic || next.Roles[1].Kind() != organization.RoleDirectoryDynamic {
		t.Fatal("native kind boundary continuation", err)
	}
	for _, variant := range []string{"ordinary", "nonmember", "other-actor", "tenant", "organization", "policy"} {
		changed := r
		switch variant {
		case "ordinary":
			changed.Authentication = f.auth("org-test-basic", "second")
		case "nonmember":
			changed.Authentication = f.auth("org-test-basic", "outsider")
		case "other-actor":
			changed.Authentication = f.auth("org-test-basic", "member")
		case "tenant":
			changed.Authentication = f.auth("org-test-scope", "owner")
		case "organization":
			changed.OrganizationID = "other-org"
		case "policy":
			policy.deny.Store(true)
		}
		if got, err := service.ListRoleDirectory(f.ctx, changed); err == nil || len(got.Roles) != 0 || got.PolicyVersion != 0 || got.NextCursor != "" {
			t.Fatal("native role scope/manager/policy leaked metadata", variant, err)
		}
		policy.deny.Store(false)
	}
	foreign := r
	foreign.Authentication, foreign.Cursor = f.auth("org-test-scope", "owner"), ""
	foreign.Limit = 200
	if got, err := service.ListRoleDirectory(f.ctx, foreign); err != nil || len(got.Roles) != 3 {
		t.Fatal("foreign tenant roles leaked or legitimate scoped statics denied", err)
	}
	check := organization.PermissionCheckRequest{Authentication: f.auth("org-test-basic", "second"), OrganizationID: metadataOrganization, OrganizationVersion: 6, Action: "document.read", ResourceType: "document", ResourceID: "one", CorrelationID: "directory-check"}
	for _, resource := range []string{"one", "two"} {
		check.ResourceID = authorization.ResourceID(resource)
		want := authorization.Allow
		if resource == "two" {
			want = authorization.Deny
		}
		if d, err := f.service.CheckPermission(f.ctx, check); err != nil || d.Outcome != want {
			t.Fatal("directory flattened per-resource permission authority", resource, err)
		}
	}
	raw := organization.DynamicRoleReadRequest{Authentication: r.Authentication, OrganizationID: metadataOrganization, Limit: 99, CorrelationID: "raw-roles"}
	old, err := service.ListDynamicRoles(f.ctx, raw)
	if err != nil || len(old.DynamicRoles) != 99 || old.NextRoleCursor != imported {
		t.Fatal("raw imported ID emission changed", err)
	}
	raw.Cursor = old.NextRoleCursor
	if got, err := service.ListDynamicRoles(f.ctx, raw); err != nil || len(got.DynamicRoles) != 1 || got.DynamicRoles[0].ID != "zz-role" || got.NextRoleCursor != "" {
		t.Fatal("raw imported ID round trip changed", err)
	}
	raw.Limit = 200
	if _, err := service.ListDynamicRoles(f.ctx, raw); err == nil {
		t.Fatal("selected directory widened raw100 API")
	}
	admin := r
	admin.Authentication, admin.Cursor = f.auth("org-test-basic", "member"), ""
	adminFirst, err := service.ListRoleDirectory(f.ctx, admin)
	if err != nil || adminFirst.NextCursor == "" {
		t.Fatal(err)
	}
	admin.Cursor = adminFirst.NextCursor
	update := dynamicRoleRequest(t, f, 6)
	update.RoleID, update.RoleVersion = imported, 1
	p, err := f.service.PrepareUpdateDynamicRole(f.ctx, update, "127.0.0.1")
	commitRole(t, f, p, err)
	if got, err := service.ListRoleDirectory(f.ctx, r); err == nil || len(got.Roles) != 0 {
		t.Fatal("stale role generation admitted continuation", err)
	}
	remove, err := f.service.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: r.Authentication, CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: 7, UserID: "member", MemberVersion: 1, CorrelationID: "directory-remove"}, "127.0.0.1")
	commitRole(t, f, remove, err)
	if got, err := service.ListRoleDirectory(f.ctx, admin); err == nil || len(got.Roles) != 0 {
		t.Fatal("removed manager retained directory authority", err)
	}
	if got, err := service.ListRoleDirectory(f.ctx, organization.RoleDirectoryRequest{Authentication: r.Authentication, OrganizationID: metadataOrganization, Limit: 200, CorrelationID: r.CorrelationID}); err != nil || len(got.Roles) != 103 || got.OrganizationVersion != 8 {
		t.Fatal("current manager could not restart at current generation", err)
	}
}

func TestRoleDirectoryNativeStaticOnlyWithoutDynamicHistory(t *testing.T) {
	f := newOrgFixture(t)
	f.compose(t)
	f.create(t, "org-test-basic")
	r := organization.RoleDirectoryRequest{Authentication: f.auth("org-test-basic", "owner"), OrganizationID: metadataOrganization, Limit: 200, CorrelationID: "static-directory"}
	page, err := f.service.ListRoleDirectory(f.ctx, r)
	if err != nil || len(page.Roles) != 3 || page.NextCursor != "" || page.OrganizationVersion != 1 {
		t.Fatal("static directory required absent custom-role history", err)
	}
	for _, entry := range page.Roles {
		if _, ok := entry.Static(); !ok {
			t.Fatal("disabled dynamic roles fabricated a persisted snapshot")
		}
	}
	r.Authentication = f.auth("org-test-basic", "outsider")
	if got, err := f.service.ListRoleDirectory(f.ctx, r); err == nil || len(got.Roles) != 0 {
		t.Fatal("nonmember obtained static directory", err)
	}
}
