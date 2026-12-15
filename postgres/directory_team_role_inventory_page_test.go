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

const DirectoryTeamRoleInventoryPagePlanSQL = directoryTeamRoleInventoryPageSQL

func TestDirectoryTeamRoleInventoryPageCursorRequiresExactScope(t *testing.T) {
	s := DirectoryTeamInventoryScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", SourceGeneration: 3, MappingVersion: 5}
	if !(DirectoryTeamRoleInventoryCursor{}).validFor(s) {
		t.Fatal("zero cursor did not start role inventory")
	}
	cursor := DirectoryTeamRoleInventoryCursor{source: s, group: "group", team: "team", user: "user"}
	if !cursor.validFor(s) {
		t.Fatal("exact role continuation rejected")
	}
	for _, malformed := range []DirectoryTeamRoleInventoryCursor{
		{source: s}, {group: "group", team: "team", user: "user"},
		{source: s, group: "group", team: "team"},
		{source: s, group: "group", team: "team", user: "bad\x00user"},
	} {
		if malformed.validFor(s) {
			t.Fatal("partial or malformed role continuation accepted")
		}
	}
}

func TestDirectoryTeamRoleInventoryPageInvalidRepositoryHasZeroOutput(t *testing.T) {
	for _, repo := range []*Repository{nil, {}} {
		got, err := repo.ObserveDirectoryTeamRoleInventoryPage(context.Background(), DirectoryTeamInventoryScope{}, DirectoryTeamRoleInventoryCursor{}, 1)
		if !errors.Is(err, organization.ErrInvalidInput) || got.More || got.Entries != nil || got.Next != (DirectoryTeamRoleInventoryCursor{}) {
			t.Fatal("invalid repository returned role inventory", err)
		}
	}
}

func TestDirectoryTeamRoleInventoryPagePrivateIdentityDisclosure(t *testing.T) {
	s := DirectoryTeamInventoryScope{TenantID: "private-tenant", OrganizationID: "private-org", ProviderID: "private-provider", ConnectionID: "private-connection", SourceGeneration: 3, MappingVersion: 5}
	cursor := DirectoryTeamRoleInventoryCursor{source: s, group: "private-group", team: "private-team", user: "private-user"}
	page := DirectoryTeamRoleInventoryPage{More: true, Next: cursor}
	for _, value := range []any{cursor, &cursor, page, &page} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(format, value), "private-") {
				t.Fatal("format disclosed private role attribution")
			}
		}
		if raw, err := json.Marshal(value); !errors.Is(err, organization.ErrSensitiveSerialization) || raw != nil {
			t.Fatal("implicit serialization disclosed role inventory")
		}
	}
}
