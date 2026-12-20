//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type rosterPolicy struct{ deny atomic.Bool }

func (p *rosterPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == authorization.Action(organization.ListTeamMembers) && p.deny.Load() {
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return (fixturePolicy{}).Decide(ctx, c)
}

// Existing native identity/session/team commands establish the actual reader
// authority. Controlled structural target bindings prove the real200-row bound;
// only the separate Reference consumer claims genuine human signup/signin.
func rosterNativeFixture(t *testing.T) (*orgFixture, *organizationpg.Service, *rosterPolicy) {
	t.Helper()
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304})
	f.teams = organization.TeamConfig{Version: 1, MaximumTeams: 10, MaximumMembers: 1000, LifecycleVersion: 1}
	f.compose(t)
	f.create(t, "org-test-basic")
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "engineering", 1))
	f.add(t, "org-test-basic", "member", organization.RoleMember, 2)
	request := teamAddRequest(t, f, "org-test-basic", 3)
	prepared, err := f.service.PrepareAddTeamMember(f.ctx, request, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, prepared)
	f.add(t, "org-test-basic", "second", organization.RoleMember, 4)
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "other", 5))
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'org-test-basic','roster-'||lpad(n::text,3,'0'),'active',1 FROM generate_series(0,200) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT 'org-test-basic',$1,'roster-'||lpad(n::text,3,'0'),'member','active',1,1 FROM generate_series(0,200) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) SELECT 'org-test-basic',$1,'engineering','roster-'||lpad(n::text,3,'0'),'active',1,1 FROM generate_series(0,200) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET member_count=204 WHERE tenant_id='org-test-basic' AND organization_id=$1`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	p := new(rosterPolicy)
	c := f.configuration
	c.Authorization = p
	service, err := organizationpg.NewService(f.participant, c)
	if err != nil {
		t.Fatal(err)
	}
	return f, service, p
}

func TestTeamRosterNativeActualMaximumAndCurrentAuthority(t *testing.T) {
	f, service, policy := rosterNativeFixture(t)
	request := organization.TeamRosterRequest{Authentication: f.auth("org-test-basic", "member"), OrganizationID: metadataOrganization, TeamID: "engineering", Limit: 200, CorrelationID: "native-roster"}
	first, err := service.ListTeamRoster(f.ctx, request)
	if err != nil || len(first.Members) != 200 || first.Members[0].UserID != "member" || first.Members[199].UserID != "roster-198" || first.NextCursor == "" {
		t.Fatal("actual selected native200-entry roster was not returned", err)
	}
	request.Cursor = first.NextCursor
	if second, err := service.ListTeamRoster(f.ctx, request); err != nil || len(second.Members) != 2 || second.Members[0].UserID != "roster-199" || second.Members[1].UserID != "roster-200" || second.NextCursor != "" {
		t.Fatal("actual selected native roster did not resume exactly", err)
	}
	for _, variant := range []string{"nonmember", "other-team", "other-actor", "foreign-tenant", "policy"} {
		changed := request
		switch variant {
		case "nonmember":
			changed.Authentication = f.auth("org-test-basic", "outsider")
		case "other-team":
			changed.TeamID = "other"
		case "other-actor":
			changed.Authentication = f.auth("org-test-basic", "owner")
		case "foreign-tenant":
			changed.Authentication.TenantID = "org-test-scope"
		case "policy":
			policy.deny.Store(true)
		}
		if page, err := service.ListTeamRoster(f.ctx, changed); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
			t.Fatal("selected native roster crossed actual current scope or permission", variant)
		}
		policy.deny.Store(false)
	}
	manager := request
	manager.Authentication, manager.Cursor = f.auth("org-test-basic", "owner"), ""
	ownerPage, err := service.ListTeamRoster(f.ctx, manager)
	if err != nil || len(ownerPage.Members) != 200 || ownerPage.NextCursor == "" {
		t.Fatal("original manager policy did not admit scoped roster", err)
	}
	remove := organization.TeamMemberRequest{Authentication: manager.Authentication, CommandID: commandID(t), OrganizationID: metadataOrganization, TeamID: "engineering", UserID: "member", OrganizationVersion: 6, TeamVersion: 2, OrganizationMemberVersion: 1, MembershipVersion: 1, CorrelationID: "roster-remove"}
	prepared, err := f.service.PrepareRemoveTeamMember(f.ctx, remove, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, prepared)
	if page, err := service.ListTeamRoster(f.ctx, request); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("removed team member retained old continuation authority")
	}
	manager.Cursor = ownerPage.NextCursor
	if page, err := service.ListTeamRoster(f.ctx, manager); err == nil || len(page.Members) != 0 || page.NextCursor != "" {
		t.Fatal("still-authorized manager resumed a changed team/organization generation")
	}
	raw := organization.TeamReadRequest{Authentication: manager.Authentication, OrganizationID: metadataOrganization, TeamID: "engineering", Limit: 200, CorrelationID: "legacy-bound"}
	if _, err := service.ListTeamMembers(f.ctx, raw); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("selected roster changed legacy raw100 limit", err)
	}
	legacyRepository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if page, err := legacyRepository.Read(f.ctx, organization.Query{Operation: organization.ListTeamMembers, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: metadataOrganization, TeamID: "engineering", Limit: 200}); !errors.Is(err, organization.ErrInvalidInput) || len(page.TeamMembers) != 0 {
		t.Fatal("selected native reader widened the original raw repository100 ceiling", err)
	}
	const imported = "team-roster-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	for _, user := range []string{imported, "zz-member"} {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('org-test-basic',$1,'active',1)`, user); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES('org-test-basic',$1,$2,'member','active',1,1)`, string(metadataOrganization), user); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) VALUES('org-test-basic',$1,'engineering',$2,'active',1,1)`, string(metadataOrganization), user); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET member_count=member_count+2 WHERE tenant_id='org-test-basic' AND organization_id=$1`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	raw.Limit, raw.Cursor = 1, "team-roster-v0"
	legacy, err := service.ListTeamMembers(f.ctx, raw)
	if err != nil || len(legacy.TeamMembers) != 1 || string(legacy.TeamMembers[0].UserID) != imported || legacy.NextTeamCursor != imported {
		t.Fatal("new scoped profile reserved a legal raw imported UserID", err)
	}
	raw.Cursor = legacy.NextTeamCursor
	if next, err := service.ListTeamMembers(f.ctx, raw); err != nil || len(next.TeamMembers) != 1 || next.TeamMembers[0].UserID != "zz-member" || next.NextTeamCursor != "" {
		t.Fatal("legacy raw imported UserID could not round trip after selected profile", err)
	}
}
