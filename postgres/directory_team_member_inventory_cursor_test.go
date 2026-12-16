package postgres

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func memberCursorFixture() (DirectoryTeamInventoryScope, DirectoryTeamMemberInventoryCursor) {
	s := DirectoryTeamInventoryScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", SourceGeneration: 3, MappingVersion: 5}
	return s, DirectoryTeamMemberInventoryCursor{source: s, group: "group", team: "team", user: "user"}
}

func TestDirectoryTeamMemberInventoryCursorCheckpointRoundTrip(t *testing.T) {
	s, cursor := memberCursorFixture()
	checkpoint, err := ExportDirectoryTeamMemberInventoryCursor(s, cursor)
	if err != nil || len(checkpoint) == 0 || len(checkpoint) > 931 {
		t.Fatal("bounded continuation export failed", err)
	}
	// This fixed v1 fixture pins framing without making implicit cursor JSON safe.
	want := "OMI\x00\x01" + "\x00\x00\x00\x00\x00\x00\x00\x03" + "\x00\x00\x00\x00\x00\x00\x00\x05" +
		"\x00\x06tenant\x00\x0corganization\x00\x08provider\x00\x0aconnection\x00\x05group\x00\x04team\x00\x04user"
	if !bytes.Equal(checkpoint, []byte(want)) {
		t.Fatal("checkpoint v1 wire changed")
	}
	got, err := RestoreDirectoryTeamMemberInventoryCursor(s, checkpoint)
	if err != nil || got != cursor {
		t.Fatal("restored continuation lost exact identity", err)
	}
	checkpoint[len(checkpoint)-1] = 'x'
	if got != cursor {
		t.Fatal("restored continuation retained caller-owned bytes")
	}

	maximum := string(bytes.Repeat([]byte("x"), 128))
	s = DirectoryTeamInventoryScope{TenantID: identity.TenantID(maximum), OrganizationID: organization.ID(maximum), ProviderID: organization.ID(maximum), ConnectionID: organization.ID(maximum), SourceGeneration: ^uint64(0), MappingVersion: ^uint64(0)}
	cursor = DirectoryTeamMemberInventoryCursor{source: s, group: organization.ID(maximum), team: organization.ID(maximum), user: identity.UserID(maximum)}
	checkpoint, err = ExportDirectoryTeamMemberInventoryCursor(s, cursor)
	if err != nil || len(checkpoint) != 931 {
		t.Fatal("maximum owner identity did not fit bounded checkpoint", err)
	}
	if got, err := RestoreDirectoryTeamMemberInventoryCursor(s, checkpoint); err != nil || got != cursor {
		t.Fatal("maximum exact identity did not round trip", err)
	}
}

func TestDirectoryTeamMemberInventoryCursorCheckpointRequiresExactScope(t *testing.T) {
	s, cursor := memberCursorFixture()
	checkpoint, err := ExportDirectoryTeamMemberInventoryCursor(s, cursor)
	if err != nil {
		t.Fatal("export fixture", err)
	}
	for _, change := range []struct {
		name  string
		apply func(*DirectoryTeamInventoryScope)
	}{
		{"tenant", func(s *DirectoryTeamInventoryScope) { s.TenantID = "other" }},
		{"organization", func(s *DirectoryTeamInventoryScope) { s.OrganizationID = "other" }},
		{"provider", func(s *DirectoryTeamInventoryScope) { s.ProviderID = "other" }},
		{"connection", func(s *DirectoryTeamInventoryScope) { s.ConnectionID = "other" }},
		{"generation", func(s *DirectoryTeamInventoryScope) { s.SourceGeneration++ }},
		{"mapping", func(s *DirectoryTeamInventoryScope) { s.MappingVersion++ }},
	} {
		t.Run(change.name, func(t *testing.T) {
			other := s
			change.apply(&other)
			if got, err := ExportDirectoryTeamMemberInventoryCursor(other, cursor); !errors.Is(err, organization.ErrInvalidInput) || got != nil {
				t.Fatal("export accepted another scope", err)
			}
			if got, err := RestoreDirectoryTeamMemberInventoryCursor(other, checkpoint); !errors.Is(err, organization.ErrInvalidInput) || got != (DirectoryTeamMemberInventoryCursor{}) {
				t.Fatal("restore accepted another scope", err)
			}
		})
	}
}

func TestDirectoryTeamMemberInventoryCursorCheckpointRejectsInvalidInput(t *testing.T) {
	s, cursor := memberCursorFixture()
	checkpoint, err := ExportDirectoryTeamMemberInventoryCursor(s, cursor)
	if err != nil {
		t.Fatal("export fixture", err)
	}
	for _, invalid := range []DirectoryTeamMemberInventoryCursor{
		{}, {source: s}, {source: s, group: "group", team: "team"},
		{source: s, group: "group", team: "team", user: "bad\x00user"},
	} {
		if got, err := ExportDirectoryTeamMemberInventoryCursor(s, invalid); !errors.Is(err, organization.ErrInvalidInput) || got != nil {
			t.Fatal("invalid or zero cursor exported", err)
		}
	}
	if got, err := RestoreDirectoryTeamMemberInventoryCursor(DirectoryTeamInventoryScope{}, checkpoint); !errors.Is(err, organization.ErrInvalidInput) || got != (DirectoryTeamMemberInventoryCursor{}) {
		t.Fatal("invalid expected scope accepted", err)
	}
	badVersion := bytes.Clone(checkpoint)
	badVersion[4]++
	badPurpose := bytes.Clone(checkpoint)
	badPurpose[0] = 'X'
	badKey := bytes.Clone(checkpoint)
	badKey[len(badKey)-1] = 0
	badLength := bytes.Clone(checkpoint)
	badLength[21], badLength[22] = 255, 255
	for _, invalid := range [][]byte{nil, {}, []byte("{}"), badVersion, badPurpose, badKey, badLength, append(bytes.Clone(checkpoint), 0), make([]byte, 932)} {
		if got, err := RestoreDirectoryTeamMemberInventoryCursor(s, invalid); !errors.Is(err, organization.ErrInvalidInput) || got != (DirectoryTeamMemberInventoryCursor{}) {
			t.Fatal("malformed or missing checkpoint restored", err)
		}
	}
	for end := range checkpoint {
		if got, err := RestoreDirectoryTeamMemberInventoryCursor(s, checkpoint[:end]); !errors.Is(err, organization.ErrInvalidInput) || got != (DirectoryTeamMemberInventoryCursor{}) {
			t.Fatal("truncated checkpoint restored", end, err)
		}
	}
}
