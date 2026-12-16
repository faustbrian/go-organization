package postgres

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func directoryPrivacyTestConfig() PrivacyDirectoryMembershipExportConfig {
	return PrivacyDirectoryMembershipExportConfig{MaximumOrganizations: 128, MaximumSourceKeysPerOrganization: 128, MaximumBytes: 64 << 10}
}

func directoryPrivacyTestRecord() privacyDirectoryMembershipExportRecord {
	return privacyDirectoryMembershipExportRecord{
		scope:        DirectoryTeamGrantScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", GroupID: "group", TeamID: "team", UserID: "user"},
		grantVersion: 1, memberVersion: 1, currentMemberVersion: 1, active: true,
	}
}

func TestPrivacyDirectoryMembershipExportBoundary(t *testing.T) {
	p, err := NewPrivacyDirectoryMembershipExportContributor(directoryPrivacyTestConfig())
	if err != nil {
		t.Fatal(err)
	}
	var _ kernel.PrivacyExportStagedContributor = p
	if position, err := p.CapturePrivacyExportCut(t.Context(), kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("zero cut Work produced directory data")
	}
	if capture, err := p.CapturePrivacyExportFragment(t.Context(), kernel.PrivacyExportFragmentWork{}); err == nil || capture != (kernel.PrivacyExportFragmentCapture{}) {
		t.Fatal("zero fragment Work produced directory data")
	}
	for _, config := range []PrivacyDirectoryMembershipExportConfig{
		{}, {MaximumOrganizations: 1, MaximumSourceKeysPerOrganization: 1, MaximumBytes: 1},
		{MaximumOrganizations: 4097, MaximumSourceKeysPerOrganization: 1, MaximumBytes: 1024},
		{MaximumOrganizations: 1, MaximumSourceKeysPerOrganization: 129, MaximumBytes: 1024},
		{MaximumOrganizations: 1, MaximumSourceKeysPerOrganization: 1, MaximumBytes: 1 << 20},
	} {
		if _, err := NewPrivacyDirectoryMembershipExportContributor(config); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unbounded reader configuration accepted", config, err)
		}
	}
}

func TestPrivacyDirectoryMembershipExportUsesNativeScopeAndOptionalRole(t *testing.T) {
	row := directoryPrivacyTestRecord()
	id, err := row.scope.RecordID()
	if err != nil {
		t.Fatal(err)
	}
	for _, selected := range []bool{false, true} {
		t.Run(map[bool]string{false: "membership-only", true: "native-selected-role"}[selected], func(t *testing.T) {
			candidate := row
			roles := []string{}
			if selected {
				role := "native-role-id"
				candidate.roleID, candidate.roleGrantVersion = &role, 1
				roles = append(roles, role)
			}
			content, err := encodePrivacyDirectoryMemberships([]privacyDirectoryMembershipExportRecord{candidate}, 4096)
			if err != nil {
				t.Fatal(err)
			}
			expected, _ := json.Marshal([]struct {
				ID             string   `json:"id"`
				OrganizationID string   `json:"organization_id"`
				Roles          []string `json:"roles"`
			}{{id, string(row.scope.OrganizationID), roles}})
			if string(content) != string(expected) {
				t.Fatalf("native scope/roles changed or an unsupported timestamp leaked: got %s, want %s", content, expected)
			}
		})
	}
}

func TestPrivacyDirectoryMembershipExportRetainsMembershipOnlyWithdrawal(t *testing.T) {
	row := directoryPrivacyTestRecord()
	before, err := encodePrivacyDirectoryMemberships([]privacyDirectoryMembershipExportRecord{row}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	// The native provider-retirement writer changes only these two fields. A
	// membership-only row has no permission-bearing role selection to renew.
	row.active, row.grantVersion = false, 2
	after, err := encodePrivacyDirectoryMemberships([]privacyDirectoryMembershipExportRecord{row}, 4096)
	if err != nil || string(after) != string(before) {
		t.Fatal("membership-only retirement changed portable fields", string(after), err)
	}
}

func TestPrivacyDirectoryMembershipExportRejectsUnsupportedSelections(t *testing.T) {
	for _, mode := range []string{"role-withdrawn", "stale-role", "stale-member", "zero-version", "invalid-scope", "invalid-role", "empty-role", "size"} {
		t.Run(mode, func(t *testing.T) {
			row := directoryPrivacyTestRecord()
			role := "native-role-id"
			row.roleID, row.roleGrantVersion = &role, 1
			maximum := uint64(4096)
			switch mode {
			case "role-withdrawn":
				row.active = false
			case "stale-role":
				row.grantVersion = 2
			case "stale-member":
				row.currentMemberVersion = 2
			case "zero-version":
				row.memberVersion = 0
			case "invalid-scope":
				row.scope.GroupID = ""
			case "invalid-role":
				role = "not a portable role"
			case "empty-role":
				role = ""
			case "size":
				maximum = 2
			}
			if content, err := encodePrivacyDirectoryMemberships([]privacyDirectoryMembershipExportRecord{row}, maximum); err == nil || content != nil {
				t.Fatal("unsupported selection became a complete or partial portable fragment", string(content), err)
			}
		})
	}
	if content, err := encodePrivacyDirectoryMemberships(nil, 2); err != nil || content != nil {
		t.Fatal("empty native partition invented a portable row", string(content), err)
	}
}

func TestPrivacyDirectoryMembershipExportOrdersNativeIDsAndRejectsDuplicateSource(t *testing.T) {
	first, second := directoryPrivacyTestRecord(), directoryPrivacyTestRecord()
	second.scope.GroupID = "other-group"
	content, err := encodePrivacyDirectoryMemberships([]privacyDirectoryMembershipExportRecord{second, first}, 4096)
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct{ ID string }
	if err := json.Unmarshal(content, &rows); err != nil || len(rows) != 2 || !slices.IsSortedFunc(rows, func(a, b struct{ ID string }) int {
		return strings.Compare(a.ID, b.ID)
	}) {
		t.Fatal("portable source did not use strict native ID order", string(content), err)
	}
	if content, err := encodePrivacyDirectoryMemberships([]privacyDirectoryMembershipExportRecord{first, first}, 4096); err == nil || content != nil {
		t.Fatal("duplicate retained source was exported twice", string(content), err)
	}
}
