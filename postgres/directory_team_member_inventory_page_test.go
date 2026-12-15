package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	organization "github.com/faustbrian/go-organization"
)

const DirectoryTeamMemberInventoryPagePlanSQL = directoryTeamMemberInventoryPageSQL

func TestDirectoryTeamMemberInventoryPageCursorRequiresExactScope(t *testing.T) {
	s := DirectoryTeamInventoryScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", SourceGeneration: 3, MappingVersion: 5}
	start := DirectoryTeamMemberInventoryCursor{}
	if !start.validFor(s) {
		t.Fatal("zero cursor did not start inventory")
	}
	cursor := DirectoryTeamMemberInventoryCursor{source: s, group: "group", team: "team", user: "user"}
	if !cursor.validFor(s) {
		t.Fatal("published exact-scope continuation rejected")
	}
	for _, change := range []func(*DirectoryTeamInventoryScope){
		func(s *DirectoryTeamInventoryScope) { s.TenantID = "other" },
		func(s *DirectoryTeamInventoryScope) { s.OrganizationID = "other" },
		func(s *DirectoryTeamInventoryScope) { s.ProviderID = "other" },
		func(s *DirectoryTeamInventoryScope) { s.ConnectionID = "other" },
		func(s *DirectoryTeamInventoryScope) { s.SourceGeneration++ },
		func(s *DirectoryTeamInventoryScope) { s.MappingVersion++ },
	} {
		other := s
		change(&other)
		if cursor.validFor(other) {
			t.Fatal("continuation accepted for another authority scope")
		}
	}
	for _, malformed := range []DirectoryTeamMemberInventoryCursor{
		{source: s}, {group: "group", team: "team", user: "user"},
		{source: s, group: "group", team: "team"},
		{source: s, group: "group", team: "team", user: "bad\x00user"},
	} {
		if malformed.validFor(s) {
			t.Fatal("partial or malformed continuation accepted")
		}
	}
}

func TestDirectoryTeamMemberInventoryPageInvalidRepositoryHasZeroOutput(t *testing.T) {
	for _, r := range []*Repository{nil, {}} {
		got, err := r.ObserveDirectoryTeamMemberInventoryPage(context.Background(), DirectoryTeamInventoryScope{}, DirectoryTeamMemberInventoryCursor{}, 1)
		if !errors.Is(err, organization.ErrInvalidInput) || got.More || got.Entries != nil || got.Next != (DirectoryTeamMemberInventoryCursor{}) {
			t.Fatal("invalid repository returned inventory", err)
		}
	}
}

func TestDirectoryTeamMemberInventoryPagePrivateIdentityDisclosure(t *testing.T) {
	s := DirectoryTeamInventoryScope{TenantID: "private-tenant", OrganizationID: "private-org", ProviderID: "private-provider", ConnectionID: "private-connection", SourceGeneration: 3, MappingVersion: 5}
	cursor := DirectoryTeamMemberInventoryCursor{source: s, group: "private-group", team: "private-team", user: "private-user"}
	page := DirectoryTeamMemberInventoryPage{More: true, Next: cursor}
	for _, value := range []any{cursor, &cursor, page, &page} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(format, value), "private-") {
				t.Fatal("format disclosed private attribution")
			}
		}
		if raw, err := json.Marshal(value); !errors.Is(err, organization.ErrSensitiveSerialization) || raw != nil {
			t.Fatal("implicit serialization disclosed inventory", err)
		}
	}
}
