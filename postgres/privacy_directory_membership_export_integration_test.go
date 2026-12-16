//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

var directoryPrivacyStorageConfig = organizationpg.PrivacyDirectoryMembershipExportConfig{
	MaximumOrganizations: 128, MaximumSourceKeysPerOrganization: 128, MaximumBytes: 64 << 10,
}

// Retained snapshots below test the native storage reader only. They are not
// evidence of SCIM admission or lifecycle tracking; the separate real SSO
// producer fixture must prove that boundary before selecting this profile.
func directoryPrivacyStorageFixture(t *testing.T) *orgFixture {
	t.Helper()
	f := newOrgFixture(t,
		organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304},
		organizationpg.DirectoryTeamGrantMigrationSource{Version: 305}, organizationpg.DynamicRoleMigrationSource{Version: 306},
		organizationpg.TeamRoleBindingMigrationSource{Version: 307}, organizationpg.DirectoryTeamRoleMigrationSource{Version: 308},
		organizationpg.MembershipSubjectIndexMigrationSource{Version: 309},
	)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	for _, query := range []string{
		`INSERT INTO organization.team_identities(tenant_id,organization_id,team_id) VALUES('org-test-basic',$1,'team')`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) VALUES('org-test-basic',$1,'team','Directory storage fixture',1)`,
		`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 VALUES('org-test-basic',$1,'provider','connection','group','team','member',1,1,true)`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, query, string(metadataOrganization)); err != nil {
			t.Fatal("seed retained native storage snapshot", err)
		}
	}
	return f
}

func readDirectoryPrivacyStorage(t *testing.T, f *orgFixture, tenant, subject string, config organizationpg.PrivacyDirectoryMembershipExportConfig) ([]byte, error) {
	t.Helper()
	rows, err := f.pool.Raw().Query(f.ctx, organizationpg.PrivacyDirectoryMembershipExportSQLForTest,
		tenant, subject, int32(config.MaximumOrganizations+1), int32(config.MaximumSourceKeysPerOrganization+1))
	if err != nil {
		return nil, err
	}
	return organizationpg.PrivacyDirectoryMembershipExportReadForTest(rows, identity.TenantID(tenant), identity.UserID(subject), config)
}

func TestPrivacyDirectoryMembershipExportStorageScopesAndSelections(t *testing.T) {
	f := directoryPrivacyStorageFixture(t)
	scope := organizationpg.DirectoryTeamGrantScope{TenantID: "org-test-basic", OrganizationID: metadataOrganization,
		ProviderID: "provider", ConnectionID: "connection", GroupID: "group", TeamID: "team", UserID: "member"}
	id, err := scope.RecordID()
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"id":"` + id + `","organization_id":"` + string(metadataOrganization) + `","roles":[]}]`
	initial, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", "member", directoryPrivacyStorageConfig)
	if err != nil || string(initial) != want {
		t.Fatal("native source identity or membership-only selection changed", string(initial), err)
	}
	for _, selected := range [][2]string{{"org-test-basic", "owner"}, {"org-test-basic", "outsider"}, {"foreign-tenant", "member"}} {
		if content, err := readDirectoryPrivacyStorage(t, f, selected[0], selected[1], directoryPrivacyStorageConfig); err != nil || content != nil {
			t.Fatal("foreign/no-source partition invented data", selected, string(content), err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_team_role_grants
 (tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 VALUES('org-test-basic',$1,'member','provider','connection','group','team','native-resource','native-role-id',1,1,1,1,1)`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	selected, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", "member", directoryPrivacyStorageConfig)
	if err != nil || !bytes.Contains(selected, []byte(`"roles":["native-role-id"]`)) || bytes.Contains(selected, []byte(`created_at`)) {
		t.Fatal("native exact selection was replaced by a label or timestamp", string(selected), err)
	}
	// This is the exact native provider-retirement storage effect. Its retained
	// selection cannot be presented as current or silently replaced by [].
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_grants SET active=false,version=version+1`); err != nil {
		t.Fatal(err)
	}
	if content, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", "member", directoryPrivacyStorageConfig); err == nil || content != nil {
		t.Fatal("retired retained role became a successful current/historical selection", string(content), err)
	}
	// Native role withdrawal deletes the selection. It does not erase the
	// parent source identity, and membership-only retirement changes no V1 data.
	if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM organization.directory_team_role_grants`); err != nil {
		t.Fatal(err)
	}
	withdrawn, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", "member", directoryPrivacyStorageConfig)
	if err != nil || !bytes.Equal(withdrawn, initial) {
		t.Fatal("retained membership-only withdrawal changed portable fields", string(withdrawn), err)
	}
}

func TestPrivacyDirectoryMembershipExportStorageDeniesInconclusiveOrStaleData(t *testing.T) {
	f := directoryPrivacyStorageFixture(t)
	config := directoryPrivacyStorageConfig
	config.MaximumBytes = 2
	if content, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", "member", config); err == nil || content != nil {
		t.Fatal("byte bound returned partial data", string(content), err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_grants SET organization_member_version=2`); err != nil {
		t.Fatal(err)
	}
	if content, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", "member", directoryPrivacyStorageConfig); err == nil || content != nil {
		t.Fatal("stale source/member epoch became exportable", string(content), err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_grants SET organization_member_version=1;
 INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,provider_id,connection_id,'other-'||n::text,team_id,'owner',1,1,true
 FROM organization.directory_team_grants CROSS JOIN generate_series(1,129) n`); err != nil {
		t.Fatal(err)
	}
	if content, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", "member", directoryPrivacyStorageConfig); err == nil || content != nil {
		t.Fatal("dense foreign-source prefix silently hid an incomplete partition", string(content), err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP INDEX organization.organization_membership_subject`); err != nil {
		t.Fatal(err)
	}
	for _, subject := range []string{"member", "outsider"} {
		if content, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", subject, directoryPrivacyStorageConfig); err == nil || content != nil {
			t.Fatal("missing all-state index became data or an empty success", subject, string(content), err)
		}
	}
}

func TestPrivacyDirectoryMembershipExportStorageOrganizationBound(t *testing.T) {
	f := directoryPrivacyStorageFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
 VALUES('org-test-basic','other-org','other-org','Other organization','active',1,2,1);
 INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
 VALUES('org-test-basic','other-org','owner','owner','active',1,1),('org-test-basic','other-org','member','member','active',1,1)`); err != nil {
		t.Fatal(err)
	}
	config := directoryPrivacyStorageConfig
	config.MaximumOrganizations = 1
	if content, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", "member", config); err == nil || content != nil {
		t.Fatal("organization bound silently omitted another retained membership", string(content), err)
	}
	content, err := readDirectoryPrivacyStorage(t, f, "org-test-basic", "member", directoryPrivacyStorageConfig)
	var rows []json.RawMessage
	if err != nil || json.Unmarshal(content, &rows) != nil || len(rows) != 1 {
		t.Fatal("an organization without directory contributions invented a source row", string(content), err)
	}
}
