//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func seedActiveTeamSelection(t *testing.T, f *orgFixture, tenant, org, user, team string) {
	t.Helper()
	for _, seed := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
VALUES($1,$2,$3,'Selection organization','active',31,1,1)`, []any{tenant, org, org}},
		{`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
VALUES($1,$2,$3,'member','active',7,11)`, []any{tenant, org, user}},
		{`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version)
VALUES($1,$2,$3,'Selection team',13)`, []any{tenant, org, team}},
		{`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version)
VALUES($1,$2,$4,$3,'active',17,7)`, []any{tenant, org, user, team}},
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, seed.query, seed.args...); err != nil {
			t.Fatal("seed current native team membership", err)
		}
	}
}

func activeTeamSelectionRepository(t *testing.T, f *orgFixture) *organizationpg.Repository {
	t.Helper()
	r, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestReadActiveTeamSelectionExactOwnMembershipAndAmbiguity(t *testing.T) {
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303})
	const tenant = "org-test-basic"
	seedActiveTeamSelection(t, f, tenant, "selection-first", "member", "engineering")
	r := activeTeamSelectionRepository(t, f)
	want := organizationpg.ActiveTeamSelection{
		Organization:       organization.Organization{TenantID: tenant, ID: "selection-first", Slug: "selection-first", Name: "Selection organization", Version: 31, Active: true},
		OrganizationMember: organization.Member{TenantID: tenant, OrganizationID: "selection-first", UserID: "member", Role: organization.RoleMember, Version: 7, AuthorizationVersion: 11, Active: true},
		Team:               organization.Team{TenantID: tenant, OrganizationID: "selection-first", ID: "engineering", Name: "Selection team", Version: 13},
		TeamMember:         organization.TeamMember{TenantID: tenant, OrganizationID: "selection-first", TeamID: "engineering", UserID: "member", Version: 17, OrganizationMemberVersion: 7, Active: true},
	}
	for _, selected := range []organization.ID{"", "selection-first"} {
		got, err := r.ReadActiveTeamSelection(f.ctx, tenant, "member", selected, "engineering")
		if err != nil || got != want {
			t.Fatalf("current exact native membership with selected org %q = %+v, %v; want %+v", selected, got, err, want)
		}
	}
	seedActiveTeamSelection(t, f, tenant, "selection-second", "member", "engineering")
	seedActiveTeamSelection(t, f, tenant, "selection-third", "member", "other-team")
	for _, tc := range []struct {
		name, user, selected, team string
	}{
		{"ambiguous-without-selected-organization", "member", "", "engineering"},
		{"authoritative-organization-never-falls-back", "member", "selection-absent", "engineering"},
		{"active-member-selected-organization-never-falls-back", "member", "selection-third", "engineering"},
		{"another-users-membership-is-not-own", "owner", "selection-first", "engineering"},
		{"missing-team", "member", "selection-first", "missing"},
		{"team-id-remains-case-sensitive", "member", "selection-first", "Engineering"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := r.ReadActiveTeamSelection(f.ctx, tenant, identity.UserID(tc.user), organization.ID(tc.selected), organization.ID(tc.team))
			if !errors.Is(err, organization.ErrForbidden) || got != (organizationpg.ActiveTeamSelection{}) {
				t.Fatalf("ineligible target disclosed selection: %+v, %v", got, err)
			}
		})
	}
	if got, err := r.ReadActiveTeamSelection(f.ctx, tenant, "member", "selection-first", "engineering"); err != nil || got != want {
		t.Fatalf("explicit organization lost exact scope beside ambiguous team ID: %+v, %v", got, err)
	}
	if got, err := r.ReadActiveTeamSelection(f.ctx, "org-test-scope", "member", "selection-first", "engineering"); !errors.Is(err, organization.ErrForbidden) || got != (organizationpg.ActiveTeamSelection{}) {
		t.Fatal("selection crossed tenant scope", got, err)
	}
}

func TestReadActiveTeamSelectionRejectsInactiveAndIncompatibleNativeState(t *testing.T) {
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304})
	const tenant = "org-test-basic"
	r := activeTeamSelectionRepository(t, f)
	for _, tc := range []struct {
		name, change string
	}{
		{"archived-organization", `UPDATE organization.organizations SET state='archived' WHERE tenant_id=$1 AND organization_id=$2`},
		{"deleted-organization", `UPDATE organization.organizations SET state='deleted' WHERE tenant_id=$1 AND organization_id=$2`},
		{"removed-organization-member", `UPDATE organization.memberships SET state='removed' WHERE tenant_id=$1 AND organization_id=$2`},
		{"removed-team-member", `UPDATE organization.team_memberships SET state='removed' WHERE tenant_id=$1 AND organization_id=$2`},
		{"readmitted-organization-member", `UPDATE organization.memberships SET version=8 WHERE tenant_id=$1 AND organization_id=$2`},
		{"deleted-live-team", `DELETE FROM organization.teams WHERE tenant_id=$1 AND organization_id=$2`},
		{"manager-without-team-membership", `WITH manager AS (UPDATE organization.memberships SET role='administrator' WHERE tenant_id=$1 AND organization_id=$2 RETURNING user_id)
DELETE FROM organization.team_memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id IN(SELECT user_id FROM manager)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			org := "selection-" + tc.name
			seedActiveTeamSelection(t, f, tenant, org, "member", "engineering")
			if _, err := f.pool.Raw().Exec(f.ctx, tc.change, tenant, org); err != nil {
				t.Fatal("establish native lifecycle state", err)
			}
			got, err := r.ReadActiveTeamSelection(f.ctx, tenant, "member", organization.ID(org), "engineering")
			if !errors.Is(err, organization.ErrForbidden) || got != (organizationpg.ActiveTeamSelection{}) {
				t.Fatalf("inactive or incompatible native state disclosed selection: %+v, %v", got, err)
			}
		})
	}
	seedActiveTeamSelection(t, f, tenant, "selection-current", "member", "engineering")
	got, err := r.ReadActiveTeamSelection(f.ctx, tenant, "member", "", "engineering")
	if err != nil || got.Organization.ID != "selection-current" {
		t.Fatal("inactive and incompatible rows made unique current membership ambiguous", got, err)
	}
}

func TestReadActiveTeamSelectionValidatesCanonicalInputsAndCancellation(t *testing.T) {
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303})
	r := activeTeamSelectionRepository(t, f)
	if got, err := r.ReadActiveTeamSelection(nil, "org-test-basic", "member", "", "engineering"); !errors.Is(err, organization.ErrInvalidInput) || got != (organizationpg.ActiveTeamSelection{}) {
		t.Fatal("nil context accepted", got, err)
	}
	for _, tc := range []struct {
		name, tenant, user, selected, team string
	}{
		{"empty-tenant", "", "member", "", "engineering"},
		{"invalid-tenant", "bad tenant", "member", "", "engineering"},
		{"empty-user", "org-test-basic", "", "", "engineering"},
		{"invalid-user", "org-test-basic", "bad user", "", "engineering"},
		{"invalid-selected-organization", "org-test-basic", "member", "bad organization", "engineering"},
		{"clear-is-not-membership-lookup", "org-test-basic", "member", "", ""},
		{"invalid-team", "org-test-basic", "member", "", "bad team"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := r.ReadActiveTeamSelection(f.ctx, identity.TenantID(tc.tenant), identity.UserID(tc.user), organization.ID(tc.selected), organization.ID(tc.team))
			if !errors.Is(err, organization.ErrInvalidInput) || got != (organizationpg.ActiveTeamSelection{}) {
				t.Fatalf("invalid canonical input accepted: %+v, %v", got, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if got, err := r.ReadActiveTeamSelection(ctx, "org-test-basic", "member", "", "engineering"); !errors.Is(err, context.Canceled) || got != (organizationpg.ActiveTeamSelection{}) {
		t.Fatal("cancellation became an authority decision", got, err)
	}
}

func TestReadActiveTeamSelectionFollowsNativeMembershipAndDeletion(t *testing.T) {
	f := lifecycleFixture(t)
	const tenant = "org-test-basic"
	f.create(t, tenant)
	f.add(t, tenant, "member", organization.RoleMember, 1)
	committedTeam(t, f, createTeam(t, f, tenant, "engineering", 2))
	add := teamAddRequest(t, f, tenant, 3)
	command, err := f.service.PrepareAddTeamMember(f.ctx, add, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, command)
	r := activeTeamSelectionRepository(t, f)
	got, err := r.ReadActiveTeamSelection(f.ctx, tenant, "member", metadataOrganization, "engineering")
	if err != nil || got.Organization.Version != 4 || got.Team.Version != 2 || got.OrganizationMember.Version != 1 || got.TeamMember.Version != 1 || got.TeamMember.OrganizationMemberVersion != 1 {
		t.Fatal("lookup did not observe actual native membership epochs", got, err)
	}
	remove := add
	remove.CommandID, remove.OrganizationVersion, remove.TeamVersion, remove.MembershipVersion = commandID(t), 4, 2, 1
	command, err = f.service.PrepareRemoveTeamMember(f.ctx, remove, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, command)
	if got, err := r.ReadActiveTeamSelection(f.ctx, tenant, "member", metadataOrganization, "engineering"); !errors.Is(err, organization.ErrForbidden) || got != (organizationpg.ActiveTeamSelection{}) {
		t.Fatal("actual native removal retained selected-team eligibility", got, err)
	}
	add.CommandID, add.OrganizationVersion, add.TeamVersion, add.MembershipVersion = commandID(t), 5, 3, 2
	command, err = f.service.PrepareAddTeamMember(f.ctx, add, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, command)
	got, err = r.ReadActiveTeamSelection(f.ctx, tenant, "member", "", "engineering")
	if err != nil || got.Organization.Version != 6 || got.Team.Version != 4 || got.TeamMember.Version != 3 {
		t.Fatal("fresh native readmission lost its current versions", got, err)
	}
	command, err = f.service.PrepareDeleteTeam(f.ctx, lifecycleDelete(t, f, tenant, 6, 4), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, command)
	if got, err := r.ReadActiveTeamSelection(f.ctx, tenant, "member", metadataOrganization, "engineering"); !errors.Is(err, organization.ErrForbidden) || got != (organizationpg.ActiveTeamSelection{}) {
		t.Fatal("actual native terminal deletion retained selected-team eligibility", got, err)
	}
}
