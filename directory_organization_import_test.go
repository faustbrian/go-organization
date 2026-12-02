package organization_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func TestDirectoryOrganizationImportPreservesBindingAndSourceOrder(t *testing.T) {
	initial := organization.DirectoryOrganizationImportSnapshot{
		TenantID: "tenant-a", SourceID: "directory-a", ExternalID: "account-0042",
		OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", SourceVersion: 41,
		State: organization.DirectoryOrganizationSourcePresent,
	}
	advanced := initial
	advanced.SourceVersion++
	tombstone := advanced
	tombstone.SourceVersion++
	tombstone.State = organization.DirectoryOrganizationSourceTombstone
	repeatedTombstone := tombstone
	repeatedTombstone.SourceVersion++
	resurrected := repeatedTombstone
	resurrected.State = organization.DirectoryOrganizationSourcePresent
	conflictingState := initial
	conflictingState.State = organization.DirectoryOrganizationSourceTombstone

	for _, tc := range []struct {
		name    string
		prior   *organization.DirectoryOrganizationImportSnapshot
		next    organization.DirectoryOrganizationImportSnapshot
		want    organization.DirectoryOrganizationImportDisposition
		wantErr error
	}{
		{"first mapping", nil, initial, organization.DirectoryOrganizationImportInsert, nil},
		{"first tombstone reserves binding", nil, tombstone, organization.DirectoryOrganizationImportInsert, nil},
		{"exact replay", &initial, initial, organization.DirectoryOrganizationImportUnchanged, nil},
		{"newer source version", &initial, advanced, organization.DirectoryOrganizationImportAdvance, nil},
		{"newer tombstone", &advanced, tombstone, organization.DirectoryOrganizationImportAdvance, nil},
		{"exact tombstone replay", &tombstone, tombstone, organization.DirectoryOrganizationImportUnchanged, nil},
		{"newer tombstone remains terminal", &tombstone, repeatedTombstone, organization.DirectoryOrganizationImportAdvance, nil},
		{"same-version changed state", &initial, conflictingState, 0, organization.ErrDirectoryOrganizationImportConflict},
		{"stale present", &advanced, initial, 0, organization.ErrDirectoryOrganizationImportStale},
		{"stale tombstone", &repeatedTombstone, tombstone, 0, organization.ErrDirectoryOrganizationImportStale},
		{"newer present cannot resurrect", &tombstone, resurrected, 0, organization.ErrDirectoryOrganizationImportTerminal},
		{"old present cannot rewind tombstone", &tombstone, initial, 0, organization.ErrDirectoryOrganizationImportStale},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := organization.DirectoryOrganizationImportSnapshot{}
			if tc.prior != nil {
				before = *tc.prior
			}
			incoming := tc.next
			got, err := organization.PlanDirectoryOrganizationImport(tc.prior, incoming)
			if got != tc.want || !errors.Is(err, tc.wantErr) {
				t.Fatalf("disposition = %v, error = %v; want %v, %v", got, err, tc.want, tc.wantErr)
			}
			if tc.prior != nil && *tc.prior != before || incoming != tc.next {
				t.Fatal("decision mutated a source snapshot")
			}
		})
	}
}

func TestDirectoryOrganizationImportRejectsRemappingAndScopeChanges(t *testing.T) {
	current := organization.DirectoryOrganizationImportSnapshot{
		TenantID: "Tenant-A", SourceID: "Directory-A", ExternalID: "Account-42",
		OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", SourceVersion: 41,
		State: organization.DirectoryOrganizationSourcePresent,
	}
	for _, tc := range []struct {
		name string
		edit func(*organization.DirectoryOrganizationImportSnapshot)
	}{
		{"tenant", func(s *organization.DirectoryOrganizationImportSnapshot) { s.TenantID = "tenant-a" }},
		{"source", func(s *organization.DirectoryOrganizationImportSnapshot) { s.SourceID = "directory-a" }},
		{"external key", func(s *organization.DirectoryOrganizationImportSnapshot) { s.ExternalID = "account-42" }},
		{"canonical organization", func(s *organization.DirectoryOrganizationImportSnapshot) {
			s.OrganizationID = "01ARZ3NDEKTSV4RRFFQ69G5FAX"
		}},
	} {
		for _, version := range []uint64{40, 41, 42} {
			t.Run(fmt.Sprintf("%s/version-%d", tc.name, version), func(t *testing.T) {
				incoming := current
				incoming.SourceVersion = version
				tc.edit(&incoming)
				got, err := organization.PlanDirectoryOrganizationImport(&current, incoming)
				if got != 0 || !errors.Is(err, organization.ErrDirectoryOrganizationImportConflict) {
					t.Fatalf("changed binding admitted: disposition = %v, error = %v", got, err)
				}
			})
		}
	}
}

func TestDirectoryOrganizationImportValidatesBothSnapshots(t *testing.T) {
	valid := organization.DirectoryOrganizationImportSnapshot{
		TenantID: "tenant-a", SourceID: "directory-a", ExternalID: "account-0042",
		OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAV", SourceVersion: ^uint64(0),
		State: organization.DirectoryOrganizationSourcePresent,
	}
	for _, tc := range []struct {
		name string
		edit func(*organization.DirectoryOrganizationImportSnapshot)
	}{
		{"zero source version", func(s *organization.DirectoryOrganizationImportSnapshot) { s.SourceVersion = 0 }},
		{"zero source state", func(s *organization.DirectoryOrganizationImportSnapshot) { s.State = 0 }},
		{"unknown source state", func(s *organization.DirectoryOrganizationImportSnapshot) { s.State = 255 }},
		{"missing tenant", func(s *organization.DirectoryOrganizationImportSnapshot) { s.TenantID = "" }},
		{"missing source", func(s *organization.DirectoryOrganizationImportSnapshot) { s.SourceID = "" }},
		{"missing external key", func(s *organization.DirectoryOrganizationImportSnapshot) { s.ExternalID = "" }},
		{"missing canonical organization", func(s *organization.DirectoryOrganizationImportSnapshot) { s.OrganizationID = "" }},
		{"invalid tenant", func(s *organization.DirectoryOrganizationImportSnapshot) { s.TenantID = "tenant\na" }},
		{"invalid source", func(s *organization.DirectoryOrganizationImportSnapshot) { s.SourceID = "source a" }},
		{"invalid external key", func(s *organization.DirectoryOrganizationImportSnapshot) { s.ExternalID = "external\x7fkey" }},
		{"invalid canonical organization", func(s *organization.DirectoryOrganizationImportSnapshot) { s.OrganizationID = "org\x00id" }},
		{"oversized tenant", func(s *organization.DirectoryOrganizationImportSnapshot) {
			s.TenantID = identity.TenantID(strings.Repeat("t", 129))
		}},
		{"oversized source", func(s *organization.DirectoryOrganizationImportSnapshot) {
			s.SourceID = organization.DirectorySourceID(strings.Repeat("s", 129))
		}},
		{"oversized external key", func(s *organization.DirectoryOrganizationImportSnapshot) {
			s.ExternalID = organization.DirectoryExternalID(strings.Repeat("e", 129))
		}},
		{"oversized canonical organization", func(s *organization.DirectoryOrganizationImportSnapshot) {
			s.OrganizationID = organization.ID(strings.Repeat("o", 129))
		}},
		{"malformed UTF-8", func(s *organization.DirectoryOrganizationImportSnapshot) {
			s.OrganizationID = organization.ID(string([]byte{0xff}))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := valid
			tc.edit(&bad)
			if !errors.Is(bad.Validate(), organization.ErrInvalidInput) {
				t.Fatal("invalid snapshot passed validation")
			}
			for _, inputs := range []struct {
				current  *organization.DirectoryOrganizationImportSnapshot
				incoming organization.DirectoryOrganizationImportSnapshot
			}{{nil, bad}, {&valid, bad}, {&bad, valid}} {
				got, err := organization.PlanDirectoryOrganizationImport(inputs.current, inputs.incoming)
				if got != 0 || !errors.Is(err, organization.ErrInvalidInput) {
					t.Fatalf("invalid supplied or stored snapshot admitted: disposition = %v, error = %v", got, err)
				}
			}
		})
	}
}

func TestDirectoryOrganizationImportPreservesAcceptedIdentifierForms(t *testing.T) {
	for _, id := range []organization.ID{
		"01ARZ3NDEKTSV4RRFFQ69G5FAV", "Mixed.Case-42", "組織-42", organization.ID(strings.Repeat("o", 128)),
	} {
		incoming := organization.DirectoryOrganizationImportSnapshot{
			TenantID: "Tenant-A", SourceID: "Directory-A", ExternalID: "Account-42",
			OrganizationID: id, SourceVersion: ^uint64(0), State: organization.DirectoryOrganizationSourcePresent,
		}
		before := incoming
		if got, err := organization.PlanDirectoryOrganizationImport(nil, incoming); got != organization.DirectoryOrganizationImportInsert || err != nil {
			t.Fatalf("accepted ID form rejected: disposition = %v, error = %v", got, err)
		}
		if incoming != before {
			t.Fatal("accepted identifiers were normalized")
		}
	}
}

func TestDirectoryOrganizationImportRedactsDiagnostics(t *testing.T) {
	snapshot := organization.DirectoryOrganizationImportSnapshot{
		TenantID: "private-tenant", SourceID: "private-source", ExternalID: "private-external-key",
		OrganizationID: "private-canonical-id", SourceVersion: 41, State: organization.DirectoryOrganizationSourcePresent,
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		got := fmt.Sprintf(format, snapshot)
		for _, private := range []string{string(snapshot.TenantID), string(snapshot.SourceID), string(snapshot.ExternalID), string(snapshot.OrganizationID)} {
			if strings.Contains(got, private) {
				t.Fatal("snapshot identifiers disclosed by diagnostic formatting")
			}
		}
	}
}

func FuzzDirectoryOrganizationImport(f *testing.F) {
	f.Add("Tenant-A", "Directory-A", "Account-42", "01ARZ3NDEKTSV4RRFFQ69G5FAV", uint64(41), uint8(1))
	f.Add("tenant", "source", "external", "組織-42", ^uint64(0), uint8(2))
	f.Add("tenant", "source", "external\x00key", "org", uint64(0), uint8(255))
	f.Fuzz(func(t *testing.T, tenant, source, external, canonical string, version uint64, state uint8) {
		snapshot := organization.DirectoryOrganizationImportSnapshot{
			TenantID: identity.TenantID(tenant), SourceID: organization.DirectorySourceID(source),
			ExternalID: organization.DirectoryExternalID(external), OrganizationID: organization.ID(canonical),
			SourceVersion: version, State: organization.DirectoryOrganizationSourceState(state),
		}
		before := snapshot
		got, err := organization.PlanDirectoryOrganizationImport(&snapshot, snapshot)
		if snapshot.Validate() != nil {
			if got != 0 || !errors.Is(err, organization.ErrInvalidInput) {
				t.Fatal("malformed replay admitted")
			}
			return
		}
		if got != organization.DirectoryOrganizationImportUnchanged || err != nil || snapshot != before {
			t.Fatal("exact replay changed accepted source state")
		}
		if version == ^uint64(0) {
			return
		}
		tombstone := snapshot
		tombstone.State = organization.DirectoryOrganizationSourceTombstone
		incoming := tombstone
		incoming.SourceVersion++
		incoming.State = organization.DirectoryOrganizationSourcePresent
		got, err = organization.PlanDirectoryOrganizationImport(&tombstone, incoming)
		if got != 0 || !errors.Is(err, organization.ErrDirectoryOrganizationImportTerminal) {
			t.Fatal("newer source state resurrected tombstone")
		}
	})
}
