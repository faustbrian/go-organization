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

type directoryPolicy struct{ deny atomic.Bool }

func (p *directoryPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == authorization.Action(organization.ListTeams) && p.deny.Load() {
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return (fixturePolicy{}).Decide(ctx, c)
}

// Original native identity/session/member/team commands establish reader
// authority. Controlled structural teams prove the real200-row maximum; only
// the separate Reference test claims genuine human signup/signin composition.
func directoryNativeFixture(t *testing.T) (*orgFixture, *organizationpg.Service, *directoryPolicy) {
	t.Helper()
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304})
	f.teams = organization.TeamConfig{Version: 1, MaximumTeams: 1000, MaximumMembers: 1000, LifecycleVersion: 1}
	f.compose(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleAdministrator, 1)
	f.add(t, "org-test-basic", "second", organization.RoleMember, 2)
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "engineering", 3))
	f.create(t, "org-test-scope")
	committedTeam(t, f, createTeam(t, f, "org-test-scope", "private", 1))
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) SELECT 'org-test-basic',$1,'directory-'||lpad(n::text,3,'0'),'Directory',1 FROM generate_series(0,200) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	policy := new(directoryPolicy)
	c := f.configuration
	c.Authorization = policy
	service, err := organizationpg.NewService(f.participant, c)
	if err != nil {
		t.Fatal(err)
	}
	return f, service, policy
}

func TestTeamDirectoryNativeActualMaximumAndCurrentAuthority(t *testing.T) {
	f, service, policy := directoryNativeFixture(t)
	request := organization.TeamDirectoryRequest{Authentication: f.auth("org-test-basic", "owner"), OrganizationID: metadataOrganization, Limit: 200, CorrelationID: "native-directory"}
	first, err := service.ListTeamDirectory(f.ctx, request)
	if err != nil || len(first.Teams) != 200 || first.Teams[0].ID != "directory-000" || first.Teams[199].ID != "directory-199" || first.NextCursor == "" {
		t.Fatal("actual selected native200-team page was not returned", err)
	}
	request.Cursor = first.NextCursor
	if second, err := service.ListTeamDirectory(f.ctx, request); err != nil || len(second.Teams) != 2 || second.Teams[0].ID != "directory-200" || second.Teams[1].ID != "engineering" || second.NextCursor != "" {
		t.Fatal("native directory continuation lost exact order/EOF", err)
	}
	for _, variant := range []string{"ordinary-member", "nonmember", "other-actor", "foreign-tenant", "foreign-organization", "policy"} {
		changed := request
		switch variant {
		case "ordinary-member":
			changed.Authentication = f.auth("org-test-basic", "second")
		case "nonmember":
			changed.Authentication = f.auth("org-test-basic", "outsider")
		case "other-actor":
			changed.Authentication = f.auth("org-test-basic", "member")
		case "foreign-tenant":
			changed.Authentication = f.auth("org-test-scope", "owner")
		case "foreign-organization":
			changed.OrganizationID = "other-org"
		case "policy":
			policy.deny.Store(true)
		}
		if page, err := service.ListTeamDirectory(f.ctx, changed); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
			t.Fatal("native directory crossed current manager/scope/policy boundary", variant, err)
		}
		policy.deny.Store(false)
	}
	foreign := request
	foreign.Authentication, foreign.Cursor = f.auth("org-test-scope", "owner"), ""
	if page, err := service.ListTeamDirectory(f.ctx, foreign); err != nil || len(page.Teams) != 1 || page.Teams[0].ID != "private" || page.NextCursor != "" {
		t.Fatal("fresh foreign-tenant manager did not retain exact tenant-local visibility", err)
	}
	admin := request
	admin.Authentication, admin.Cursor = f.auth("org-test-basic", "member"), ""
	adminPage, err := service.ListTeamDirectory(f.ctx, admin)
	if err != nil || len(adminPage.Teams) != 200 || adminPage.NextCursor == "" {
		t.Fatal("original administrator authority did not admit scoped directory", err)
	}
	admin.Cursor = adminPage.NextCursor
	prepared, err := f.service.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, UserID: "member", OrganizationVersion: 4, MemberVersion: 1, CorrelationID: "directory-remove"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native manager removal did not commit", err)
	}
	if page, err := service.ListTeamDirectory(f.ctx, admin); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
		t.Fatal("removed manager retained directory continuation authority", err)
	}
	if page, err := service.ListTeamDirectory(f.ctx, request); err == nil || len(page.Teams) != 0 || page.NextCursor != "" {
		t.Fatal("still-authorized owner resumed stale organization generation", err)
	}
	request.Cursor = ""
	if page, err := service.ListTeamDirectory(f.ctx, request); err != nil || len(page.Teams) != 200 {
		t.Fatal("current owner could not restart after authority change", err)
	}

	const imported = "team-list-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	for _, id := range []string{imported, "zz-team"} {
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) VALUES('org-test-basic',$1,$2,'Imported',1)`, string(metadataOrganization), id); err != nil {
			t.Fatal(err)
		}
	}
	raw := organization.TeamReadRequest{Authentication: request.Authentication, OrganizationID: metadataOrganization, Cursor: "engineering", Limit: 1, CorrelationID: "legacy-directory"}
	legacy, err := service.ListTeams(f.ctx, raw)
	if err != nil || len(legacy.Teams) != 1 || legacy.Teams[0].ID != organization.ID(imported) || legacy.NextTeamCursor != imported {
		t.Fatal("original raw reader did not return valid imported TeamID literally", err)
	}
	raw.Cursor = legacy.NextTeamCursor
	if next, err := service.ListTeams(f.ctx, raw); err != nil || len(next.Teams) != 1 || next.Teams[0].ID != "zz-team" || next.NextTeamCursor != "" {
		t.Fatal("returned legacy raw TeamID failed exact native round trip", err)
	}
	raw.Cursor, raw.Limit = "", 200
	if _, err := service.ListTeams(f.ctx, raw); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("selected directory widened raw service100 ceiling", err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if page, err := repository.Read(f.ctx, organization.Query{Operation: organization.ListTeams, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: metadataOrganization, Limit: 200}); !errors.Is(err, organization.ErrInvalidInput) || len(page.Teams) != 0 {
		t.Fatal("selected directory widened raw repository100 ceiling", err)
	}
}
