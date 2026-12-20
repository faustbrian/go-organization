//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type memberDirectoryPolicy struct{ deny atomic.Bool }

func (p *memberDirectoryPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == authorization.Action(organization.ListMembers) && p.deny.Load() {
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return (fixturePolicy{}).Decide(ctx, c)
}

// Original native identity/session/member commands establish the actual reader.
// Controlled structural active targets prove real200-row projection,
// not writer quota admission or signup; genuine Reference proves composition.
func memberDirectoryNativeFixture(t *testing.T) (*orgFixture, *organizationpg.Service, *memberDirectoryPolicy) {
	t.Helper()
	f := newOrgFixture(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	f.add(t, "org-test-basic", "second", organization.RoleMember, 2)
	f.create(t, "org-test-scope")
	f.add(t, "org-test-scope", "member", organization.RoleMember, 1)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'org-test-basic','directory-'||lpad(n::text,3,'0'),'active',1 FROM generate_series(0,200) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT 'org-test-basic',$1,'directory-'||lpad(n::text,3,'0'),'member','active',1,1 FROM generate_series(0,200) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'org-test-basic','aaa-retired-'||lpad(n::text,4,'0'),'active',1 FROM generate_series(0,200) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT 'org-test-basic',$1,'aaa-retired-'||lpad(n::text,4,'0'),'member','removed',2,2 FROM generate_series(0,200) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET member_count=204 WHERE tenant_id='org-test-basic' AND organization_id=$1`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	p := new(memberDirectoryPolicy)
	c := f.configuration
	c.Authorization = p
	service, err := organizationpg.NewService(f.participant, c)
	if err != nil {
		t.Fatal(err)
	}
	return f, service, p
}

func TestMemberDirectoryNativeActualMaximumAndCurrentAuthority(t *testing.T) {
	f, service, policy := memberDirectoryNativeFixture(t)
	request := organization.MemberDirectoryRequest{Authentication: f.auth("org-test-basic", "member"), OrganizationID: metadataOrganization, Limit: 200, CorrelationID: "native-member-directory"}
	first, err := service.ListMemberDirectory(f.ctx, request)
	if err != nil || len(first.Members) != 200 || first.Members[0].UserID != "directory-000" || first.Members[199].UserID != "directory-199" || first.NextCursor == "" {
		t.Fatal("actual selected unfiltered200-member page not returned", err)
	}
	request.Cursor = first.NextCursor
	if next, err := service.ListMemberDirectory(f.ctx, request); err != nil || len(next.Members) != 4 || next.Members[0].UserID != "directory-200" || next.Members[3].UserID != "second" || next.NextCursor != "" {
		t.Fatal("native member continuation lost exact order/EOF", err)
	}
	for _, variant := range []string{"nonmember", "other-member", "foreign-tenant", "foreign-organization", "policy"} {
		changed := request
		switch variant {
		case "nonmember":
			changed.Authentication = f.auth("org-test-basic", "outsider")
		case "other-member":
			changed.Authentication = f.auth("org-test-basic", "second")
		case "foreign-tenant":
			changed.Authentication = f.auth("org-test-scope", "member")
		case "foreign-organization":
			changed.OrganizationID = "other-org"
		case "policy":
			policy.deny.Store(true)
		}
		if page, err := service.ListMemberDirectory(f.ctx, changed); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("native member directory crossed current self/tenant/policy scope", variant, err)
		}
		policy.deny.Store(false)
	}
	foreign := request
	foreign.Authentication, foreign.Cursor = f.auth("org-test-scope", "member"), ""
	if page, err := service.ListMemberDirectory(f.ctx, foreign); err != nil || len(page.Members) != 2 || page.Members[0].UserID != "member" || page.Members[1].UserID != "owner" || page.NextCursor != "" {
		t.Fatal("fresh actual foreign-tenant member did not retain tenant-local projection", err)
	}
	owner := request
	owner.Authentication, owner.Cursor = f.auth("org-test-basic", "owner"), ""
	ownerPage, err := service.ListMemberDirectory(f.ctx, owner)
	if err != nil || len(ownerPage.Members) != 200 || ownerPage.NextCursor == "" {
		t.Fatal("owner current member policy lost directory admission", err)
	}
	owner.Cursor = ownerPage.NextCursor
	prepared, err := f.service.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, UserID: "member", OrganizationVersion: 3, MemberVersion: 1, CorrelationID: "member-directory-remove"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual directory reader removal", err)
	}
	for _, old := range []organization.MemberDirectoryRequest{request, owner} {
		if page, err := service.ListMemberDirectory(f.ctx, old); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("removed member/still-active stale owner retained continuation", err)
		}
	}
	owner.Cursor = ""
	if page, err := service.ListMemberDirectory(f.ctx, owner); err != nil || len(page.Members) != 200 {
		t.Fatal("current owner could not restart current projection", err)
	}
	const imported = "member-directory-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('org-test-basic',$1,'active',1)`, imported); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES('org-test-basic',$1,$2,'member','active',1,1)`, string(metadataOrganization), imported); err != nil {
		t.Fatal(err)
	}
	raw := organization.ReadRequest{Authentication: owner.Authentication, OrganizationID: metadataOrganization, Cursor: "directory-999", Limit: 1, CorrelationID: "legacy-member-directory"}
	legacy, err := service.ListMembers(f.ctx, raw)
	if err != nil || len(legacy.Members) != 1 || legacy.Members[0].UserID != imported || legacy.NextCursor != imported {
		t.Fatal("original raw member cursor did not return valid imported UserID literally", err)
	}
	raw.Cursor = legacy.NextCursor
	if next, err := service.ListMembers(f.ctx, raw); err != nil || len(next.Members) != 1 || next.Members[0].UserID != "owner" || next.NextCursor != "owner" {
		t.Fatal("returned raw member ID was reinterpreted", err)
	}
	raw.Cursor, raw.Limit = "", 200
	if _, err := service.ListMembers(f.ctx, raw); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("selected member directory widened legacy raw100", err)
	}
	raw.Search = "directory-"
	if searched, err := service.ListMembers(f.ctx, raw); err != nil || len(searched.Members) != 200 || searched.NextCursor == "" {
		t.Fatal("private extraction changed accepted searched200", err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if page, err := repository.Read(f.ctx, organization.Query{Operation: organization.ListMembers, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: metadataOrganization, Limit: 200}); !errors.Is(err, organization.ErrInvalidInput) || len(page.Members) != 0 {
		t.Fatal("selected reader widened original raw repository100 ceiling", err)
	}
}
