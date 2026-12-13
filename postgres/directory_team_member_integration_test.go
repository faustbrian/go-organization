//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func installDirectoryTeamMemberMigration(t *testing.T, f *orgFixture) {
	t.Helper()
	steps, err := (organizationpg.DirectoryTeamMemberMigrationSource{Version: 400}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	history := append(append(migrationList(nil), f.history...), steps...)
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("apply/replay optional member provenance migration", err)
		}
	}
}

func directoryTeamMemberInput(t *testing.T, f *orgFixture, repo *organizationpg.Repository, scope organizationpg.DirectoryTeamGrantScope, active bool) organizationpg.DirectoryTeamGrantInput {
	t.Helper()
	observed, err := repo.ObserveDirectoryTeamMembership(f.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	input := directoryTeamInput()
	input.Scope, input.User.TenantID, input.User.ID, input.Active = scope, scope.TenantID, scope.UserID, active
	input.OrganizationVersion, input.CredentialVersion = observed.OrganizationVersion, observed.CredentialVersion
	input.MemberVersion, input.MemberAuthorizationVersion = observed.MemberVersion, observed.MemberAuthorizationVersion
	input.TeamVersion, input.User.Version, input.ExpectedVersion = observed.TeamVersion, observed.UserVersion, observed.Version
	return input
}

func directoryTeamMemberSnapshot(t *testing.T, f *orgFixture) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'parents',(SELECT jsonb_agg(to_jsonb(g) ORDER BY tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id) FROM organization.directory_team_grants g),
 'members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id) FROM organization.directory_team_member_sources m),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id) FROM organization.directory_team_role_grants r))::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestDirectoryTeamMemberNativeLastWriterReplayLegacyAndWithdrawal(t *testing.T) {
	f, repo, inventoryScope := directoryTeamInventoryFixture(t)
	installDirectoryTeamMemberMigration(t, f)
	owner, coordinator, registry := directoryTeamWorkCoordinator(t, f)
	source := organizationpg.DirectoryTeamMemberSource{Scope: organizationpg.DirectoryTeamGrantScope{
		TenantID: inventoryScope.TenantID, OrganizationID: inventoryScope.OrganizationID, ProviderID: inventoryScope.ProviderID,
		ConnectionID: inventoryScope.ConnectionID, GroupID: "group-a", TeamID: "engineering", UserID: "member",
	}, MemberResourceID: "first-member-resource", ProviderVersion: 11, MappingVersion: 13, ConnectionVersion: 17}
	observe := func(want organizationpg.DirectoryTeamMemberSource, version uint64, active bool) {
		t.Helper()
		got, err := repo.ObserveDirectoryTeamMemberInventory(f.ctx, inventoryScope, 1)
		if err != nil || !got.Complete || len(got.Entries) != 1 || got.Entries[0].Source != want || got.Entries[0].Parent.Version != version || got.Entries[0].Parent.Active != active {
			t.Fatal("wrong exact last writer at retained parent version", err)
		}
		legacy, err := repo.ObserveDirectoryTeamInventory(f.ctx, inventoryScope, 1)
		if err != nil || !reflect.DeepEqual(legacy.Entries, []organizationpg.DirectoryTeamInventoryEntry{got.Entries[0].Parent}) {
			t.Fatal("opt-in changed old parent/role facts", err)
		}
	}
	owner.memberSource = &source
	command, plan := directoryTeamNativeCommand(t, coordinator, registry, owner, directoryTeamMemberInput(t, f, repo, source.Scope, true))
	for range 2 {
		result, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("original attributed command/replay", err)
		}
	}
	if owner.applyCalls != 1 {
		t.Fatal("replay repeated attributed write")
	}
	observe(source, 1, true)
	// A second source member can map to the SAME local parent. It overwrites the
	// last writer; neither first nor second is inferred to be the unique origin.
	source.MemberResourceID = "second-member-resource"
	command, plan = directoryTeamNativeCommand(t, coordinator, registry, owner, directoryTeamMemberInput(t, f, repo, source.Scope, true))
	if _, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); err != nil {
		t.Fatal(err)
	}
	observe(source, 2, true)
	// Existing same-state commands do write a new parent epoch. They must not
	// borrow the previous resource, even though effective presence is unchanged.
	owner.memberSource = nil
	command, plan = directoryTeamNativeCommand(t, coordinator, registry, owner, directoryTeamMemberInput(t, f, repo, source.Scope, true))
	if _, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); err != nil {
		t.Fatal(err)
	}
	observe(organizationpg.DirectoryTeamMemberSource{}, 3, true)
	owner.memberSource = &source
	command, plan = directoryTeamNativeCommand(t, coordinator, registry, owner, directoryTeamMemberInput(t, f, repo, source.Scope, false))
	if _, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); err != nil {
		t.Fatal(err)
	}
	observe(source, 4, false)
	before := directoryTeamMemberSnapshot(t, f)
	if _, err := repo.ObserveDirectoryTeamMemberInventory(f.ctx, inventoryScope, 1); err != nil || directoryTeamMemberSnapshot(t, f) != before {
		t.Fatal("inventory mutated retained provenance", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_grants SET organization_member_version=organization_member_version+1 WHERE group_id='group-a'`); err != nil {
		t.Fatal(err)
	}
	observe(organizationpg.DirectoryTeamMemberSource{}, 4, false)
}

func TestDirectoryTeamMemberNativeWrongEvidenceFinalFencesAndRollback(t *testing.T) {
	f, repo, inventoryScope := directoryTeamInventoryFixture(t)
	installDirectoryTeamMemberMigration(t, f)
	owner, coordinator, registry := directoryTeamWorkCoordinator(t, f)
	source := organizationpg.DirectoryTeamMemberSource{Scope: organizationpg.DirectoryTeamGrantScope{
		TenantID: inventoryScope.TenantID, OrganizationID: inventoryScope.OrganizationID, ProviderID: inventoryScope.ProviderID,
		ConnectionID: inventoryScope.ConnectionID, GroupID: "group-a", TeamID: "engineering", UserID: "member",
	}, MemberResourceID: "member-resource", ProviderVersion: 11, MappingVersion: 13, ConnectionVersion: 17}
	owner.memberSource = &source
	for _, mode := range []string{"missing field", "wrong field", "resource", "grant", "member", "provider", "mapping", "connection", "final denied", "wrong target version", "reconstructed command"} {
		t.Run(mode, func(t *testing.T) {
			owner.memberFieldMode, owner.corruptMemberAfterApply = "", ""
			owner.denyFinal, owner.reconstruct = mode == "final denied", mode == "reconstructed command"
			switch mode {
			case "missing field":
				owner.memberFieldMode = "omit"
			case "wrong field":
				owner.memberFieldMode = "wrong"
			case "resource", "grant", "member", "provider", "mapping", "connection":
				owner.corruptMemberAfterApply = mode
			}
			input := directoryTeamMemberInput(t, f, repo, source.Scope, true)
			if mode == "wrong target version" {
				input.MemberVersion++
			}
			before := directoryTeamMemberSnapshot(t, f)
			command, plan := directoryTeamNativeCommand(t, coordinator, registry, owner, input)
			got, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
			if err == nil || got.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("wrong exact evidence committed")
			}
			if directoryTeamMemberSnapshot(t, f) != before {
				t.Fatal("denied command left provisional parent/member/role effects")
			}
		})
	}
}

func TestDirectoryTeamMemberMixedRoleAndRoleOnlyInvalidation(t *testing.T) {
	f, view := directoryTeamRolePermissionFixture(t)
	installDirectoryTeamMemberMigration(t, f)
	owner, coordinator, registry := directoryTeamWorkCoordinator(t, f)
	source := organizationpg.DirectoryTeamMemberSource{Scope: organizationpg.DirectoryTeamGrantScope{TenantID: "org-test-basic", OrganizationID: metadataOrganization,
		ProviderID: "provider", ConnectionID: "connection", GroupID: "group-a", TeamID: "engineering", UserID: "member"},
		MemberResourceID: "same-member-resource", ProviderVersion: 2, MappingVersion: 3, ConnectionVersion: 4}
	role := organizationpg.DirectoryTeamRoleSource{Scope: source.Scope, MemberResourceID: source.MemberResourceID, RoleID: "reader", ProviderVersion: 2, MappingVersion: 3, ConnectionVersion: 4}
	owner.memberSource = &source
	for _, memberEnabled := range []bool{true, false} {
		if !memberEnabled {
			owner.memberSource = nil
		}
		input := directoryTeamMemberInput(t, f, owner.repository, source.Scope, true)
		command, plan := directoryTeamNativeCommand(t, coordinator, registry, owner, input, directoryTeamRoleTarget{source: role, bindingVersion: view.TeamRoleBinding.Version})
		result, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("mixed/role-only original Work", err)
		}
		var matching bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM organization.directory_team_grants g JOIN organization.directory_team_member_sources m
 USING(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id)
 WHERE m.grant_version=g.version AND m.organization_member_version=g.organization_member_version)`).Scan(&matching); err != nil || matching != memberEnabled {
			t.Fatal("role-only update borrowed old member provenance", err)
		}
		roles, err := owner.repository.ObserveDirectoryTeamRoleAttribution(f.ctx, source.Scope, "reader")
		if err != nil || roles.Retained != role || roles.RetainedGrantVersion != input.ExpectedVersion+1 {
			t.Fatal("member provenance changed role meaning", err)
		}
	}
}

func TestDirectoryTeamMemberInventoryLegacyEmptyOverflowAndDenied(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	installDirectoryTeamMemberMigration(t, f)
	got, err := repo.ObserveDirectoryTeamMemberInventory(f.ctx, s, 1)
	if err != nil || !got.Complete || len(got.Entries) != 0 {
		t.Fatal("empty member inventory", err)
	}
	for _, group := range []organization.ID{"legacy-a", "legacy-b"} {
		seedDirectoryTeamAttributionMembership(t, f, organizationpg.DirectoryTeamGrantScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: group, TeamID: "engineering", UserID: "member"})
	}
	got, err = repo.ObserveDirectoryTeamMemberInventory(f.ctx, s, 2)
	if err != nil || !got.Complete || len(got.Entries) != 2 || got.Entries[0].Source != (organizationpg.DirectoryTeamMemberSource{}) || got.Entries[1].Source != (organizationpg.DirectoryTeamMemberSource{}) {
		t.Fatal("legacy parents were attributed or omitted", err)
	}
	got, err = repo.ObserveDirectoryTeamMemberInventory(f.ctx, s, 1)
	if err != nil || got.Complete || got.Entries != nil {
		t.Fatal("overflow disclosed a prefix", err)
	}
	s.SourceGeneration++
	got, err = repo.ObserveDirectoryTeamMemberInventory(f.ctx, s, 2)
	if !errors.Is(err, organization.ErrForbidden) || got.Complete || got.Entries != nil {
		t.Fatal("stale source disclosed provenance", err)
	}
}
