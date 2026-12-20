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

type myDirectoryPolicy struct{ deny atomic.Bool }

func (p *myDirectoryPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == authorization.Action(organization.ListMyTeams) && p.deny.Load() {
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return (fixturePolicy{}).Decide(ctx, c)
}

// Original native identity/session/member/team commands establish reader
// authority and one own binding. Controlled structural teams prove actual200
// output after2000 other-user bindings; Reference separately proves signup.
func myDirectoryNativeFixture(t *testing.T) (*orgFixture, *organizationpg.Service, *myDirectoryPolicy) {
	t.Helper()
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304})
	f.teams = organization.TeamConfig{Version: 1, MaximumTeams: 10000, MaximumMembers: 1000, LifecycleVersion: 1}
	f.compose(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	f.add(t, "org-test-basic", "second", organization.RoleMember, 2)
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "engineering", 3))
	add := teamAddRequest(t, f, "org-test-basic", 4)
	prepared, err := f.service.PrepareAddTeamMember(f.ctx, add, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, prepared)
	f.create(t, "org-test-scope")
	committedTeam(t, f, createTeam(t, f, "org-test-scope", "private", 1))
	foreign := organization.TeamMemberRequest{Authentication: f.auth("org-test-scope", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, TeamID: "private", UserID: "owner", OrganizationVersion: 2, TeamVersion: 1, OrganizationMemberVersion: 1, CorrelationID: "my-directory-foreign"}
	prepared, err = f.service.PrepareAddTeamMember(f.ctx, foreign, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, prepared)
	for _, statement := range []string{
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) SELECT 'org-test-basic',$1,'mine-'||lpad(n::text,3,'0'),'Mine',1 FROM generate_series(0,200) n`,
		`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) SELECT 'org-test-basic',$1,'mine-'||lpad(n::text,3,'0'),'member','active',1,1 FROM generate_series(0,200) n`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) SELECT 'org-test-basic',$1,'aaa-other-'||lpad(n::text,4,'0'),'Other user',1 FROM generate_series(0,1999) n`,
		`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) SELECT 'org-test-basic',$1,'aaa-other-'||lpad(n::text,4,'0'),'second','active',1,1 FROM generate_series(0,1999) n`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, string(metadataOrganization)); err != nil {
			t.Fatal(err)
		}
	}
	p := new(myDirectoryPolicy)
	c := f.configuration
	c.Authorization = p
	service, err := organizationpg.NewService(f.participant, c)
	if err != nil {
		t.Fatal(err)
	}
	return f, service, p
}

func TestMyTeamDirectoryNativeActualMaximumAndCurrentOwnBindings(t *testing.T) {
	f, service, policy := myDirectoryNativeFixture(t)
	request := organization.MyTeamDirectoryRequest{Authentication: f.auth("org-test-basic", "member"), OrganizationID: metadataOrganization, Limit: 200, CorrelationID: "native-my-directory"}
	first, err := service.ListMyTeamDirectory(f.ctx, request)
	if err != nil || len(first.Teams) != 200 || first.Teams[0].ID != "engineering" || first.Teams[199].ID != "mine-198" || first.NextCursor == "" {
		t.Fatal("actual own200-team page did not filter other-user teams before LIMIT", err)
	}
	request.Cursor = first.NextCursor
	if second, err := service.ListMyTeamDirectory(f.ctx, request); err != nil || len(second.Teams) != 2 || second.Teams[0].ID != "mine-199" || second.Teams[1].ID != "mine-200" || second.NextCursor != "" {
		t.Fatal("native own-team continuation lost exact order/EOF", err)
	}
	for _, variant := range []string{"owner", "other-member", "nonmember", "foreign-tenant", "foreign-organization", "policy"} {
		changed := request
		switch variant {
		case "owner":
			changed.Authentication = f.auth("org-test-basic", "owner")
		case "other-member":
			changed.Authentication = f.auth("org-test-basic", "second")
		case "nonmember":
			changed.Authentication = f.auth("org-test-basic", "outsider")
		case "foreign-tenant":
			changed.Authentication = f.auth("org-test-scope", "owner")
		case "foreign-organization":
			changed.OrganizationID = "other-org"
		case "policy":
			policy.deny.Store(true)
		}
		if page, err := service.ListMyTeamDirectory(f.ctx, changed); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
			t.Fatal("own-team locator crossed actor/tenant/policy scope", variant, err)
		}
		policy.deny.Store(false)
	}
	owner := request
	owner.Authentication, owner.Cursor = f.auth("org-test-basic", "owner"), ""
	if page, err := service.ListMyTeamDirectory(f.ctx, owner); err != nil || len(page.Teams) != 0 || page.NextCursor != "" {
		t.Fatal("manager authority incorrectly conferred global MyTeams visibility", err)
	}
	other := request
	other.Authentication, other.Cursor = f.auth("org-test-basic", "second"), ""
	otherPage, err := service.ListMyTeamDirectory(f.ctx, other)
	if err != nil || len(otherPage.Teams) != 200 || otherPage.Teams[0].ID != "aaa-other-0000" || otherPage.NextCursor == "" {
		t.Fatal("other actual member did not retain only their own teams", err)
	}
	other.Cursor = otherPage.NextCursor
	foreign := request
	foreign.Authentication, foreign.Cursor = f.auth("org-test-scope", "owner"), ""
	if page, err := service.ListMyTeamDirectory(f.ctx, foreign); err != nil || len(page.Teams) != 1 || page.Teams[0].ID != "private" || page.NextCursor != "" {
		t.Fatal("tenant-local own-team reader crossed actual tenant scope", err)
	}
	prepared, err := f.service.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, UserID: "member", OrganizationVersion: 5, MemberVersion: 1, CorrelationID: "my-directory-remove"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native own-member removal did not commit", err)
	}
	for _, old := range []organization.MyTeamDirectoryRequest{request, other} {
		if page, err := service.ListMyTeamDirectory(f.ctx, old); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
			t.Fatal("removed member/still-active stale generation retained continuation", err)
		}
	}
	request.Cursor = ""
	if page, err := service.ListMyTeamDirectory(f.ctx, request); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
		t.Fatal("removed member restarted own-team metadata read", err)
	}
	prepared, err = f.service.PrepareAddMember(f.ctx, organization.MemberRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, UserID: "member", Role: organization.RoleMember, OrganizationVersion: 6, MemberVersion: 2, CorrelationID: "my-directory-readmit"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native own-member readmission did not commit", err)
	}
	if page, err := service.ListMyTeamDirectory(f.ctx, request); err != nil || len(page.Teams) != 0 || page.NextCursor != "" {
		t.Fatal("old-admission team bindings resurrected after actual readmission", err)
	}
	const imported = "my-team-list-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	for _, id := range []string{imported, "zz-team"} {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) VALUES('org-test-basic',$1,$2,'Imported',1)`, string(metadataOrganization), id); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) VALUES('org-test-basic',$1,$2,'member','active',1,3)`, string(metadataOrganization), id); err != nil {
			t.Fatal(err)
		}
	}
	raw := organization.TeamReadRequest{Authentication: request.Authentication, OrganizationID: metadataOrganization, Limit: 1, CorrelationID: "legacy-my-directory"}
	legacy, err := service.ListMyTeams(f.ctx, raw)
	if err != nil || len(legacy.Teams) != 1 || legacy.Teams[0].ID != organization.ID(imported) || legacy.NextTeamCursor != imported {
		t.Fatal("original raw MyTeams did not return valid imported TeamID literally", err)
	}
	raw.Cursor = legacy.NextTeamCursor
	if next, err := service.ListMyTeams(f.ctx, raw); err != nil || len(next.Teams) != 1 || next.Teams[0].ID != "zz-team" || next.NextTeamCursor != "" {
		t.Fatal("returned raw own-team ID failed exact native round trip", err)
	}
	raw.Cursor, raw.Limit = "", 200
	if _, err := service.ListMyTeams(f.ctx, raw); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("selected own-team directory widened raw service100 ceiling", err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if page, err := repository.Read(f.ctx, organization.Query{Operation: organization.ListMyTeams, TenantID: "org-test-basic", ActorID: "member", OrganizationID: metadataOrganization, Limit: 200}); !errors.Is(err, organization.ErrInvalidInput) || len(page.Teams) != 0 {
		t.Fatal("selected own-team reader widened raw repository100 ceiling", err)
	}
}
