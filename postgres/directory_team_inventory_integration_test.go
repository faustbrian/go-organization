//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func directoryTeamInventoryFixture(t *testing.T) (*orgFixture, *organizationpg.Repository, organizationpg.DirectoryTeamInventoryScope) {
	t.Helper()
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304},
		organizationpg.DynamicRoleMigrationSource{Version: 305}, organizationpg.TeamRoleBindingMigrationSource{Version: 306},
		organizationpg.CredentialAuthorityMigrationSource{Version: 307}, organizationpg.DirectoryTeamGrantMigrationSource{Version: 308},
		organizationpg.DirectoryTeamRoleMigrationSource{Version: 309}, organizationpg.ProviderRoleGrantMigrationSource{Version: 310},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 311},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 312, ValidationVersion: 313})
	f.teams = organization.TeamConfig{Version: 1, MaximumTeams: 10, MaximumMembers: 10, LifecycleVersion: 1}
	f.compose(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "engineering", 2))
	s := organizationpg.DirectoryTeamInventoryScope{TenantID: "org-test-basic", OrganizationID: metadataOrganization, ProviderID: "provider", ConnectionID: "connection", SourceGeneration: 11, MappingVersion: 13}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.provider_role_sources
 (tenant_id,organization_id,provider_id,generation,mapping_version,active)
 VALUES($1,$2,$3,11,13,true)`, string(s.TenantID), string(s.OrganizationID), string(s.ProviderID)); err != nil {
		t.Fatal("seed live exact source", err)
	}
	return f, directoryTeamRoleAttributionRepository(t, f), s
}

func TestDirectoryTeamInventoryRetainsOrderedParentsAndOptionalExactRole(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "analytics", 3))
	base := organizationpg.DirectoryTeamGrantScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: "group-a", TeamID: "engineering", UserID: "member"}
	retained := organizationpg.DirectoryTeamRoleSource{Scope: base, MemberResourceID: "old-member-resource", RoleID: "old-role", ProviderVersion: 2, MappingVersion: 3, ConnectionVersion: 5}
	seedDirectoryTeamRoleAttribution(t, f, retained, 19)
	for _, query := range []string{
		`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 VALUES($1,$2,'provider','connection','group-b','engineering','member',17,2,false),
 ($1,$2,'provider','connection','group-c','engineering','member',23,1,true),
 ($1,$2,'provider','connection','group-a','engineering','owner',29,1,true),
 ($1,$2,'provider','connection','group-a','analytics','member',41,2,true),
 ($1,$2,'provider','other-connection','group-a','engineering','member',31,1,true),
 ($1,$2,'other-provider','connection','group-a','engineering','member',37,1,true)`,
		`INSERT INTO organization.directory_team_role_grants(tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 VALUES($1,$2,'member','provider','other-connection','group-a','engineering','other-resource','other-role',31,41,43,47,53)`,
		`UPDATE organization.memberships SET version=2 WHERE tenant_id=$1 AND organization_id=$2 AND user_id='member'`,
		`UPDATE organization.directory_team_grants SET version=11,organization_member_version=2 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='connection' AND group_id='group-a' AND team_id='engineering' AND user_id='member'`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, query, string(s.TenantID), string(s.OrganizationID)); err != nil {
			t.Fatal("seed retained parent partition", err)
		}
	}
	before := directoryTeamRoleAttributionSnapshot(t, f)
	const sourceAuthoritySQL = `SELECT jsonb_build_object(
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'authority',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities a))::text`
	var sourceBefore string
	if err := f.pool.Raw().QueryRow(f.ctx, sourceAuthoritySQL).Scan(&sourceBefore); err != nil {
		t.Fatal(err)
	}
	got, err := repo.ObserveDirectoryTeamInventory(f.ctx, s, 5)
	want := []organizationpg.DirectoryTeamInventoryEntry{
		{Scope: base, Active: true, Version: 41, MemberVersion: 2},
		{Scope: base, Active: true, Version: 11, MemberVersion: 2, Retained: retained, RetainedGrantVersion: 7, RetainedBindingVersion: 19},
		{Scope: base, Active: true, Version: 29, MemberVersion: 1},
		{Scope: base, Active: false, Version: 17, MemberVersion: 2},
		{Scope: base, Active: true, Version: 23, MemberVersion: 1},
	}
	want[0].Scope.TeamID = "analytics"
	want[2].Scope.UserID = "owner"
	want[3].Scope.GroupID = "group-b"
	want[4].Scope.GroupID = "group-c"
	if err != nil || !got.Complete || !reflect.DeepEqual(got.Entries, want) {
		t.Fatal("inventory lost ordered raw parents or exact retained metadata", err)
	}
	for _, limit := range []uint16{1, 4} {
		incomplete, err := repo.ObserveDirectoryTeamInventory(f.ctx, s, limit)
		if err != nil || incomplete.Complete || incomplete.Entries != nil {
			t.Fatal("over-budget inventory disclosed a partial prefix", err)
		}
	}
	if after := directoryTeamRoleAttributionSnapshot(t, f); after != before {
		t.Fatal("inventory changed retained data or native authority")
	}
	var sourceAfter string
	if err := f.pool.Raw().QueryRow(f.ctx, sourceAuthoritySQL).Scan(&sourceAfter); err != nil || sourceAfter != sourceBefore {
		t.Fatal("inventory changed live source authority", err)
	}
}

func TestDirectoryTeamInventoryCompleteEmptyAndExactSourceDenials(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	canceled, cancel := context.WithCancel(f.ctx)
	cancel()
	if got, err := repo.ObserveDirectoryTeamInventory(canceled, s, 128); !errors.Is(err, context.Canceled) || got.Complete || got.Entries != nil {
		t.Fatal("canceled read returned an observation", err)
	}
	for _, connection := range []organization.ID{"connection", "unknown-connection"} {
		selected := s
		selected.ConnectionID = connection
		got, err := repo.ObserveDirectoryTeamInventory(f.ctx, selected, 128)
		if err != nil || !got.Complete || len(got.Entries) != 0 {
			t.Fatal("admitted empty scope was not complete; connection ID is scope, not SCIM authority", err)
		}
	}
	for _, change := range []func(*organizationpg.DirectoryTeamInventoryScope){
		func(s *organizationpg.DirectoryTeamInventoryScope) { s.SourceGeneration++ },
		func(s *organizationpg.DirectoryTeamInventoryScope) { s.MappingVersion++ },
		func(s *organizationpg.DirectoryTeamInventoryScope) { s.ProviderID = "other-provider" },
		func(s *organizationpg.DirectoryTeamInventoryScope) { s.TenantID = "org-test-scope" },
		func(s *organizationpg.DirectoryTeamInventoryScope) { s.OrganizationID = "other-organization" },
	} {
		selected := s
		change(&selected)
		got, err := repo.ObserveDirectoryTeamInventory(f.ctx, selected, 128)
		if !errors.Is(err, organization.ErrForbidden) || got.Complete || got.Entries != nil {
			t.Fatal("stale or foreign source returned an observation", err)
		}
	}
	for _, limit := range []uint16{0, 129, 65535} {
		got, err := repo.ObserveDirectoryTeamInventory(f.ctx, s, limit)
		if !errors.Is(err, organization.ErrInvalidInput) || got.Complete || got.Entries != nil {
			t.Fatal("invalid bound returned an observation", err)
		}
	}
	for _, queries := range [][]string{
		{`UPDATE organization.organizations SET state='archived' WHERE tenant_id=$1 AND organization_id=$2`},
		{`UPDATE organization.organizations SET state='active' WHERE tenant_id=$1 AND organization_id=$2`, `UPDATE organization.provider_role_sources SET active=false WHERE tenant_id=$1 AND organization_id=$2`},
		{`UPDATE organization.provider_role_sources SET deletion_cascade_id=decode(repeat('01',16),'hex') WHERE tenant_id=$1 AND organization_id=$2`},
	} {
		for _, query := range queries {
			if _, err := f.pool.Raw().Exec(f.ctx, query, string(s.TenantID), string(s.OrganizationID)); err != nil {
				t.Fatal("set denied owner state", err)
			}
		}
		got, err := repo.ObserveDirectoryTeamInventory(f.ctx, s, 128)
		if !errors.Is(err, organization.ErrForbidden) || got.Complete || got.Entries != nil {
			t.Fatal("inactive or tombstoned owner returned an observation", err)
		}
	}
}

func TestDirectoryTeamInventoryMaximumBoundReturnsNoOverflowPrefix(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT $1,$2,$3,$4,'bounded-'||lpad(n::text,3,'0'),'engineering','member',1,1,n%2=0 FROM generate_series(1,128) n`,
		string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID)); err != nil {
		t.Fatal("seed maximum admitted retained batch", err)
	}
	got, err := repo.ObserveDirectoryTeamInventory(f.ctx, s, 128)
	if err != nil || !got.Complete || len(got.Entries) != 128 || got.Entries[0].Scope.GroupID != "bounded-001" || got.Entries[127].Scope.GroupID != "bounded-128" {
		t.Fatal("exact maximum batch was truncated or unordered", err)
	}
	seedDirectoryTeamAttributionMembership(t, f, organizationpg.DirectoryTeamGrantScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: "overflow", TeamID: "engineering", UserID: "member"})
	got, err = repo.ObserveDirectoryTeamInventory(f.ctx, s, 128)
	if err != nil || got.Complete || got.Entries != nil {
		t.Fatal("maximum overflow disclosed a prefix", err)
	}
}
