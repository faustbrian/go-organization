//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type directoryTeamRoleInventoryPageConsumer interface {
	ObserveDirectoryTeamRoleInventoryPage(context.Context, organizationpg.DirectoryTeamInventoryScope, organizationpg.DirectoryTeamRoleInventoryCursor, uint16) (organizationpg.DirectoryTeamRoleInventoryPage, error)
}

func directoryTeamRolePageReader(t *testing.T, repo *organizationpg.Repository) directoryTeamRoleInventoryPageConsumer {
	t.Helper()
	consumer, ok := any(repo).(directoryTeamRoleInventoryPageConsumer)
	if !ok {
		t.Fatal("native repository cannot page retained roles without ordinary member storage")
	}
	return consumer
}

func assertDirectoryTeamRoleOnlyStorage(t *testing.T, f *orgFixture) {
	t.Helper()
	var rolePresent, memberAbsent bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('organization.directory_team_role_grants') IS NOT NULL,
 to_regclass('organization.directory_team_member_sources') IS NULL`).Scan(&rolePresent, &memberAbsent); err != nil || !rolePresent || !memberAbsent {
		t.Fatal("fixture must install real role history without ordinary member storage", err)
	}
}

func TestDirectoryTeamRoleInventoryPagesTraverseRoleOnlyHistoryBeyond128(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	assertDirectoryTeamRoleOnlyStorage(t, f)
	reader := directoryTeamRolePageReader(t, repo)
	for _, statement := range []string{
		`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT $1,$2,$3,partition.connection,'role-page-'||lpad(n::text,3,'0'),'engineering','member',7,2,n%3=0
 FROM (VALUES($4::text),('neighbor')) partition(connection) CROSS JOIN generate_series(1,259) n`,
		`INSERT INTO organization.directory_team_role_grants
 (tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,'retained-resource','historical-role',3,5,2,3,4
 FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4
 AND substring(group_id from 11)::integer%2=0`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID)); err != nil {
			t.Fatal("seed retained role and legacy parent history", err)
		}
	}
	before := directoryTeamRoleAttributionSnapshot(t, f)
	whole, err := repo.ObserveDirectoryTeamInventory(f.ctx, s, 128)
	if err != nil || whole.Complete || whole.Entries != nil {
		t.Fatal("incumbent whole role observation exposed an overflow prefix", err)
	}
	for _, limit := range []uint16{1, 128} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			var cursor organizationpg.DirectoryTeamRoleInventoryCursor
			count := 0
			for {
				page, err := reader.ObserveDirectoryTeamRoleInventoryPage(f.ctx, s, cursor, limit)
				if err != nil || len(page.Entries) == 0 || len(page.Entries) > int(limit) {
					t.Fatal("bounded role-only continuation failed", err, len(page.Entries))
				}
				for _, entry := range page.Entries {
					count++
					if entry.Scope.GroupID != organization.ID(fmt.Sprintf("role-page-%03d", count)) || entry.Scope.ConnectionID != s.ConnectionID ||
						entry.Version != 7 || entry.MemberVersion != 2 || entry.Active != (count%3 == 0) {
						t.Fatal("role page omitted, duplicated, reordered or reinterpreted a retained parent", count)
					}
					if count%2 != 0 {
						if entry.Retained != (organizationpg.DirectoryTeamRoleSource{}) || entry.RetainedGrantVersion != 0 || entry.RetainedBindingVersion != 0 {
							t.Fatal("legacy parent acquired fabricated role attribution", count)
						}
					} else if entry.Retained.Scope != entry.Scope || entry.RetainedGrantVersion != 3 || entry.RetainedBindingVersion != 5 ||
						entry.Retained.MemberResourceID != "retained-resource" || entry.Retained.RoleID != "historical-role" ||
						entry.Retained.ProviderVersion != 2 || entry.Retained.MappingVersion != 3 || entry.Retained.ConnectionVersion != 4 {
						t.Fatal("role page lost exact historical attribution or substituted current epochs", count)
					}
				}
				if !page.More {
					if count != 259 || page.Next != (organizationpg.DirectoryTeamRoleInventoryCursor{}) {
						t.Fatal("wrong statement-local role tail", count)
					}
					break
				}
				if page.Next == cursor || len(page.Entries) != int(limit) || count >= 259 {
					t.Fatal("non-advancing role continuation")
				}
				cursor = page.Next
			}
		})
	}
	if directoryTeamRoleAttributionSnapshot(t, f) != before {
		t.Fatal("role-only pages wrote retained grants, local access, Users or command effects")
	}
	assertDirectoryTeamRoleOnlyStorage(t, f)
}

func TestDirectoryTeamRoleInventoryPagesFenceCompoundKeysAndCurrentSource(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	assertDirectoryTeamRoleOnlyStorage(t, f)
	reader := directoryTeamRolePageReader(t, repo)
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "analytics", 3))
	f.add(t, "org-test-basic", "second", organization.RoleMember, 4)
	keys := []organizationpg.DirectoryTeamGrantScope{
		{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: "group", TeamID: "analytics", UserID: "member"},
		{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: "group", TeamID: "analytics", UserID: "second"},
		{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: "group", TeamID: "engineering", UserID: "member"},
	}
	for _, key := range keys {
		seedDirectoryTeamAttributionMembership(t, f, key)
	}
	var cursor, firstContinuation organizationpg.DirectoryTeamRoleInventoryCursor
	for index, key := range keys {
		page, err := reader.ObserveDirectoryTeamRoleInventoryPage(f.ctx, s, cursor, 1)
		if err != nil || len(page.Entries) != 1 || page.Entries[0].Scope != key || page.More != (index < len(keys)-1) {
			t.Fatal("compound parent key boundary changed", err, index)
		}
		if index == 0 {
			firstContinuation = page.Next
			for _, change := range []func(*organizationpg.DirectoryTeamInventoryScope){
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.TenantID = "other" },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.OrganizationID = "other" },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.ProviderID = "other" },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.ConnectionID = "other" },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.SourceGeneration++ },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.MappingVersion++ },
			} {
				other := s
				change(&other)
				got, err := reader.ObserveDirectoryTeamRoleInventoryPage(f.ctx, other, page.Next, 1)
				if !errors.Is(err, organization.ErrInvalidInput) || !reflect.DeepEqual(got, organizationpg.DirectoryTeamRoleInventoryPage{}) {
					t.Fatal("role continuation reused against another exact source", err)
				}
			}
		}
		cursor = page.Next
	}
	for _, mutation := range []string{
		`UPDATE organization.provider_role_sources SET generation=generation+1`,
		`UPDATE organization.provider_role_sources SET generation=generation-1,mapping_version=mapping_version+1`,
		`UPDATE organization.provider_role_sources SET mapping_version=mapping_version-1,active=false`,
		`UPDATE organization.provider_role_sources SET active=true; UPDATE organization.organizations SET state='archived'`,
		`UPDATE organization.organizations SET state='active'; UPDATE organization.provider_role_sources SET active=false,deletion_cascade_id=decode(repeat('01',16),'hex')`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, mutation); err != nil {
			t.Fatal(err)
		}
		for _, after := range []organizationpg.DirectoryTeamRoleInventoryCursor{{}, firstContinuation} {
			got, err := reader.ObserveDirectoryTeamRoleInventoryPage(f.ctx, s, after, 1)
			if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(got, organizationpg.DirectoryTeamRoleInventoryPage{}) {
				t.Fatal("role page retained stale source or organization authority", err)
			}
		}
	}
}

func TestDirectoryTeamRoleInventoryPagesEmptyExactTailAndInvalidBounds(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	assertDirectoryTeamRoleOnlyStorage(t, f)
	reader := directoryTeamRolePageReader(t, repo)
	zero := organizationpg.DirectoryTeamRoleInventoryPage{}
	if got, err := reader.ObserveDirectoryTeamRoleInventoryPage(f.ctx, s, organizationpg.DirectoryTeamRoleInventoryCursor{}, 128); err != nil || !reflect.DeepEqual(got, zero) {
		t.Fatal("admitted empty role-only scope", err)
	}
	for _, limit := range []uint16{0, 129, 65535} {
		if got, err := reader.ObserveDirectoryTeamRoleInventoryPage(f.ctx, s, organizationpg.DirectoryTeamRoleInventoryCursor{}, limit); !errors.Is(err, organization.ErrInvalidInput) || !reflect.DeepEqual(got, zero) {
			t.Fatal("invalid role page bound disclosed attribution", err)
		}
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if got, err := reader.ObserveDirectoryTeamRoleInventoryPage(ctx, s, organizationpg.DirectoryTeamRoleInventoryCursor{}, 128); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, zero) {
		t.Fatal("cancelled role page disclosed attribution", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT $1,$2,$3,$4,'exact-'||lpad(n::text,3,'0'),'engineering','member',7,2,false FROM generate_series(1,128) n`,
		string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID)); err != nil {
		t.Fatal("seed the exact maximum role-only tail", err)
	}
	if got, err := reader.ObserveDirectoryTeamRoleInventoryPage(f.ctx, s, organizationpg.DirectoryTeamRoleInventoryCursor{}, 128); err != nil || len(got.Entries) != 128 || got.More || got.Next != (organizationpg.DirectoryTeamRoleInventoryCursor{}) {
		t.Fatal("exact maximum tail claimed an additional page", err)
	}
}
