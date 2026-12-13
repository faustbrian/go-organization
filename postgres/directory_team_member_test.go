package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func directoryTeamMemberSource() organizationpg.DirectoryTeamMemberSource {
	return organizationpg.DirectoryTeamMemberSource{Scope: directoryTeamInput().Scope, MemberResourceID: "private-resource", ProviderVersion: 3, MappingVersion: 5, ConnectionVersion: 7}
}

func TestDirectoryTeamMemberSourcePreservesLegacyCommandAndBindsExactEvidence(t *testing.T) {
	input, source := directoryTeamInput(), directoryTeamMemberSource()
	legacy, _ := organizationpg.NewDirectoryTeamGrantUpdate(input)
	legacyField, _ := legacy.Field()
	if _, err := legacy.MemberSourceField(); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("legacy update manufactured member evidence", err)
	}
	if _, err := (organizationpg.DirectoryTeamGrantUpdate{}).MemberSourceField(); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("zero update manufactured member evidence", err)
	}
	update, err := organizationpg.NewDirectoryTeamGrantUpdateWithMemberSource(input, source)
	if err != nil || update.RecordID() != legacy.RecordID() || update.BeforeVersion() != legacy.BeforeVersion() || update.AfterVersion() != legacy.AfterVersion() {
		t.Fatal("opt-in changed legacy parent identity or version", err)
	}
	field, _ := update.Field()
	if !bytes.Equal(field.Value.Bytes, legacyField.Value.Bytes) {
		t.Fatal("opt-in changed the existing command field")
	}
	evidence, err := update.MemberSourceField()
	if err != nil || evidence.Name != "organization.directory-team-member-source" || len(evidence.Value.Bytes) != 32 || !update.MatchesMemberSource(source, true) || update.MatchesMemberSource(source, false) || legacy.MatchesMemberSource(source, true) {
		t.Fatal("exact member source field or comparison", err)
	}
	for name, edit := range map[string]func(*organizationpg.DirectoryTeamMemberSource){
		"resource":           func(s *organizationpg.DirectoryTeamMemberSource) { s.MemberResourceID = "other-resource" },
		"provider version":   func(s *organizationpg.DirectoryTeamMemberSource) { s.ProviderVersion++ },
		"mapping version":    func(s *organizationpg.DirectoryTeamMemberSource) { s.MappingVersion++ },
		"connection version": func(s *organizationpg.DirectoryTeamMemberSource) { s.ConnectionVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := source
			edit(&changed)
			other, err := organizationpg.NewDirectoryTeamGrantUpdateWithMemberSource(input, changed)
			if err != nil {
				t.Fatal(err)
			}
			otherField, _ := other.MemberSourceField()
			if bytes.Equal(evidence.Value.Bytes, otherField.Value.Bytes) || update.MatchesMemberSource(changed, true) {
				t.Fatal("changed source reused evidence")
			}
		})
	}
	for _, edit := range []func(*organizationpg.DirectoryTeamGrantInput){
		func(i *organizationpg.DirectoryTeamGrantInput) { i.ExpectedVersion++ },
		func(i *organizationpg.DirectoryTeamGrantInput) { i.MemberVersion++ },
		func(i *organizationpg.DirectoryTeamGrantInput) { i.Active = false },
	} {
		changed := input
		edit(&changed)
		other, err := organizationpg.NewDirectoryTeamGrantUpdateWithMemberSource(changed, source)
		if err != nil {
			t.Fatal(err)
		}
		otherField, _ := other.MemberSourceField()
		if bytes.Equal(evidence.Value.Bytes, otherField.Value.Bytes) {
			t.Fatal("evidence was not coupled to exact parent mutation")
		}
	}
	evidence.Value.Bytes[0] ^= 0xff
	fresh, _ := update.MemberSourceField()
	if bytes.Equal(evidence.Value.Bytes, fresh.Value.Bytes) {
		t.Fatal("field aliases immutable source")
	}
}

func TestDirectoryTeamMemberSourceRejectsIncompleteEvidenceAndMixedRoleMismatch(t *testing.T) {
	for _, edit := range []func(*organizationpg.DirectoryTeamMemberSource){
		func(s *organizationpg.DirectoryTeamMemberSource) { s.Scope.UserID = "other" },
		func(s *organizationpg.DirectoryTeamMemberSource) { s.Scope.ProviderID = "other" },
		func(s *organizationpg.DirectoryTeamMemberSource) { s.Scope.ConnectionID = "other" },
		func(s *organizationpg.DirectoryTeamMemberSource) { s.MemberResourceID = "" },
		func(s *organizationpg.DirectoryTeamMemberSource) {
			s.MemberResourceID = organization.ID(strings.Repeat("x", 257))
		},
		func(s *organizationpg.DirectoryTeamMemberSource) { s.ProviderVersion = 0 },
		func(s *organizationpg.DirectoryTeamMemberSource) { s.MappingVersion = 0 },
		func(s *organizationpg.DirectoryTeamMemberSource) { s.ConnectionVersion = 0 },
	} {
		source := directoryTeamMemberSource()
		edit(&source)
		if _, err := organizationpg.NewDirectoryTeamGrantUpdateWithMemberSource(directoryTeamInput(), source); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("incomplete source accepted", err)
		}
	}
	source := directoryTeamMemberSource()
	grant, _ := organizationpg.NewDirectoryTeamGrantUpdateWithMemberSource(directoryTeamInput(), source)
	role := organizationpg.DirectoryTeamRoleSource{Scope: source.Scope, MemberResourceID: source.MemberResourceID, RoleID: "role", ProviderVersion: source.ProviderVersion, MappingVersion: source.MappingVersion, ConnectionVersion: source.ConnectionVersion}
	if _, err := organizationpg.NewDirectoryTeamRoleUpdate(grant, role, 1); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*organizationpg.DirectoryTeamRoleSource){
		func(s *organizationpg.DirectoryTeamRoleSource) { s.MemberResourceID = "different-member" },
		func(s *organizationpg.DirectoryTeamRoleSource) { s.ProviderVersion++ },
		func(s *organizationpg.DirectoryTeamRoleSource) { s.MappingVersion++ },
		func(s *organizationpg.DirectoryTeamRoleSource) { s.ConnectionVersion++ },
	} {
		changed := role
		edit(&changed)
		if _, err := organizationpg.NewDirectoryTeamRoleUpdate(grant, changed, 1); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("mixed role lent different source evidence to member provenance", err)
		}
	}
}

func TestDirectoryTeamMemberInventoryIsPrivate(t *testing.T) {
	source := directoryTeamMemberSource()
	entry := organizationpg.DirectoryTeamMemberInventoryEntry{Source: source}
	for _, value := range []any{source, &source, entry, &entry, organizationpg.DirectoryTeamMemberInventory{Complete: true, Entries: []organizationpg.DirectoryTeamMemberInventoryEntry{entry}}} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			if strings.Contains(fmt.Sprintf(format, value), "private-resource") {
				t.Fatal("private member disclosed")
			}
		}
		if wire, err := json.Marshal(value); !errors.Is(err, organization.ErrSensitiveSerialization) || wire != nil {
			t.Fatal("private member serialized", err)
		}
	}
}
