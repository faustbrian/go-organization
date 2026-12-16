//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestDirectoryTeamMemberInventoryCursorCheckpointResumesNativePager(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	installDirectoryTeamMemberMigration(t, f)
	for _, group := range []organization.ID{"group-a", "group-b"} {
		seedDirectoryTeamAttributionMembership(t, f, organizationpg.DirectoryTeamGrantScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: group, TeamID: "engineering", UserID: "member"})
	}
	before := directoryTeamMemberSnapshot(t, f)
	first, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, organizationpg.DirectoryTeamMemberInventoryCursor{}, 1)
	if err != nil || !first.More || len(first.Entries) != 1 || first.Entries[0].Parent.Scope.GroupID != "group-a" {
		t.Fatal("first native page", err)
	}
	checkpoint, err := organizationpg.ExportDirectoryTeamMemberInventoryCursor(s, first.Next)
	if err != nil {
		t.Fatal("save original continuation", err)
	}
	// Reconstruct from bytes with a fresh repository, not a retained in-process cursor.
	first = organizationpg.DirectoryTeamMemberInventoryPage{}
	restarted := directoryTeamRoleAttributionRepository(t, f)
	continued, err := organizationpg.RestoreDirectoryTeamMemberInventoryCursor(s, checkpoint)
	if err != nil {
		t.Fatal("restore original continuation", err)
	}
	last, err := restarted.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, continued, 1)
	if err != nil || last.More || len(last.Entries) != 1 || last.Entries[0].Parent.Scope.GroupID != "group-b" || last.Next != (organizationpg.DirectoryTeamMemberInventoryCursor{}) {
		t.Fatal("restart did not resume exact second page", err)
	}
	if directoryTeamMemberSnapshot(t, f) != before {
		t.Fatal("checkpoint read changed retained state")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_sources SET generation=generation+1`); err != nil {
		t.Fatal("advance source generation", err)
	}
	got, err := restarted.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, continued, 1)
	if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(got, organizationpg.DirectoryTeamMemberInventoryPage{}) {
		t.Fatal("restored continuation bypassed current source authority", err)
	}
}
