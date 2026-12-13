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

func TestDirectoryTeamInventoryScopeRequiresExactLiveSourceAndConnection(t *testing.T) {
	valid := DirectoryTeamInventoryScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", SourceGeneration: 3, MappingVersion: 5}
	if !valid.valid() {
		t.Fatal("complete exact scope rejected")
	}
	for _, change := range []func(*DirectoryTeamInventoryScope){
		func(s *DirectoryTeamInventoryScope) { s.TenantID = "" },
		func(s *DirectoryTeamInventoryScope) { s.OrganizationID = "" },
		func(s *DirectoryTeamInventoryScope) { s.ProviderID = "" },
		func(s *DirectoryTeamInventoryScope) { s.ConnectionID = "" },
		func(s *DirectoryTeamInventoryScope) { s.ConnectionID = "bad\x00connection" },
		func(s *DirectoryTeamInventoryScope) { s.SourceGeneration = 0 },
		func(s *DirectoryTeamInventoryScope) { s.MappingVersion = 0 },
	} {
		s := valid
		change(&s)
		if s.valid() {
			t.Fatal("incomplete source scope accepted")
		}
	}
}

func TestDirectoryTeamInventoryRejectsInvalidRepositoryWithoutObservation(t *testing.T) {
	for _, r := range []*Repository{nil, {}} {
		got, err := r.ObserveDirectoryTeamInventory(context.Background(), DirectoryTeamInventoryScope{}, 1)
		if !errors.Is(err, organization.ErrInvalidInput) || got.Complete || got.Entries != nil {
			t.Fatal("invalid repository returned an observation", err)
		}
	}
}

func TestDirectoryTeamInventoryPrivateIdentityDisclosure(t *testing.T) {
	s := DirectoryTeamInventoryScope{TenantID: "private-tenant", OrganizationID: "private-org", ProviderID: "private-provider", ConnectionID: "private-connection", SourceGeneration: 3, MappingVersion: 5}
	e := DirectoryTeamInventoryEntry{Scope: DirectoryTeamGrantScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: "private-group", TeamID: "private-team", UserID: "private-user"}, Version: 7, MemberVersion: 11, Active: true,
		Retained: DirectoryTeamRoleSource{MemberResourceID: "private-resource", RoleID: "private-role"}, RetainedGrantVersion: 13, RetainedBindingVersion: 17}
	for _, value := range []any{s, &s, e, &e, DirectoryTeamInventory{Complete: true, Entries: []DirectoryTeamInventoryEntry{e}}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(format, value), "private-") {
				t.Fatal("format disclosed private attribution")
			}
		}
		if raw, err := json.Marshal(value); !errors.Is(err, organization.ErrSensitiveSerialization) || raw != nil {
			t.Fatal("implicit serialization disclosed attribution", err)
		}
	}
}
