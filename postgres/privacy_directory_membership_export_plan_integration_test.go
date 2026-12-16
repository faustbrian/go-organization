//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type directoryPrivacyPlanNode struct {
	Relation string                     `json:"Relation Name"`
	Rows     float64                    `json:"Actual Rows"`
	Loops    float64                    `json:"Actual Loops"`
	Filtered float64                    `json:"Rows Removed by Filter"`
	Rechecks float64                    `json:"Rows Removed by Index Recheck"`
	Plans    []directoryPrivacyPlanNode `json:"Plans"`
}

func directoryPrivacyExamined(node directoryPrivacyPlanNode, relation string) float64 {
	var examined float64
	if node.Relation == relation {
		examined = (node.Rows + node.Filtered + node.Rechecks) * node.Loops
	}
	for _, child := range node.Plans {
		examined += directoryPrivacyExamined(child, relation)
	}
	return examined
}

func TestPrivacyDirectoryMembershipExportActualBoundPlans(t *testing.T) {
	f := newOrgFixture(t,
		organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304},
		organizationpg.DirectoryTeamGrantMigrationSource{Version: 305}, organizationpg.DynamicRoleMigrationSource{Version: 306},
		organizationpg.TeamRoleBindingMigrationSource{Version: 307}, organizationpg.DirectoryTeamRoleMigrationSource{Version: 308},
		organizationpg.MembershipSubjectIndexMigrationSource{Version: 309},
	)
	seedMembershipSubjectPlanRows(t, f)
	// This is representative retained-storage/query evidence, not proof that
	// the deliberately dense unsupported prefix was admitted by a SCIM writer.
	for _, statement := range []string{
		`INSERT INTO organization.team_identities(tenant_id,organization_id,team_id)
 SELECT tenant_id,organization_id,'plan-team' FROM organization.organizations
 WHERE tenant_id='org-test-basic' AND organization_id IN('subject-org-00001','subject-org-00101','subject-org-00102','subject-org-00103')`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version)
 SELECT tenant_id,organization_id,team_id,'Synthetic directory plan team',1 FROM organization.team_identities`,
		`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,'plan-provider','plan-connection','dense-'||lpad(n::text,5,'0'),team_id,'owner',1,1,true
 FROM organization.team_identities CROSS JOIN generate_series(1,10000) n WHERE organization_id='subject-org-00001'`,
		`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,'plan-provider','plan-connection','sparse-group',team_id,'second',1,1,true
 FROM organization.team_identities WHERE organization_id<>'subject-org-00001'`,
		`INSERT INTO organization.directory_team_role_grants(tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,'native-resource','native-role-id',version,1,1,1,1
 FROM organization.directory_team_grants`,
		`ANALYZE organization.memberships; ANALYZE organization.directory_team_grants; ANALYZE organization.directory_team_role_grants`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement); err != nil {
			t.Fatal("populate bounded native storage distribution", err)
		}
	}
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	query := organizationpg.PrivacyDirectoryMembershipExportSQLForTest
	description, err := connection.Conn().Prepare(f.ctx, "privacy_directory_actual_read", query)
	if err != nil || len(description.ParamOIDs) != 4 {
		t.Fatal("cannot describe actual directory statement and typed bindings", err)
	}
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	config := organizationpg.PrivacyDirectoryMembershipExportConfig{MaximumOrganizations: 512, MaximumSourceKeysPerOrganization: 128, MaximumBytes: 256 << 10}
	for _, selected := range []struct {
		tenant, subject                      string
		organizations, portableRows, roles int
		unavailable                         bool
	}{
		{"org-test-basic", "second", 3, 3, 3, false},
		{"org-test-basic", "member", 320, 0, 0, true},
		{"org-test-scope", "member", 256, 0, 0, false},
		{"org-test-basic", "outsider", 0, 0, 0, false},
		{"org-test-basic", "owner", 513, 0, 129, true},
	} {
		args := []any{selected.tenant, selected.subject, int32(config.MaximumOrganizations + 1), int32(config.MaximumSourceKeysPerOrganization + 1)}
		var content []byte
		var samples [3]time.Duration
		for i := range samples {
			started := time.Now()
			rows, err := connection.Query(f.ctx, query, args...)
			if err != nil {
				t.Fatal(err)
			}
			body, err := organizationpg.PrivacyDirectoryMembershipExportReadForTest(rows, identity.TenantID(selected.tenant), identity.UserID(selected.subject), config)
			samples[i] = time.Since(started)
			if selected.unavailable {
				if err == nil || body != nil {
					t.Fatal("dense/inconclusive prefix became complete data")
				}
				continue
			}
			if err != nil || i > 0 && !bytes.Equal(content, body) {
				t.Fatal("bounded native subject projection changed", err)
			}
			content = body
		}
		var records []json.RawMessage
		if len(content) != 0 && json.Unmarshal(content, &records) != nil || len(records) != selected.portableRows {
			t.Fatal("query result differs from the selected native partition", string(content))
		}
		var plan []byte
		if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query, args...).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		var decoded []struct{ Plan directoryPrivacyPlanNode }
		if err := json.Unmarshal(plan, &decoded); err != nil || len(decoded) != 1 {
			t.Fatal("cannot inspect actual native examined work", err)
		}
		for _, bound := range []struct {
			relation string
			maximum  int
		}{
			{"memberships", selected.organizations},
			{"directory_team_grants", selected.organizations * int(config.MaximumSourceKeysPerOrganization+1)},
			{"directory_team_role_grants", selected.roles},
		} {
			if examined := directoryPrivacyExamined(decoded[0].Plan, bound.relation); examined > float64(bound.maximum) {
				t.Fatalf("%s examined %.0f native rows for a selected bound of %d: %s", bound.relation, examined, bound.maximum, plan)
			}
		}
		t.Logf("engine=%s actual native scope=(%s,%s) bindings=(string,string,int32,int32) OIDs=%v organization_limit=%d source_limit=%d portable_rows=%d unavailable=%v fragment_bytes=%d warm query+transfer+decode samples=%v plan=%s",
			engine, selected.tenant, selected.subject, description.ParamOIDs, config.MaximumOrganizations+1, config.MaximumSourceKeysPerOrganization+1,
			selected.portableRows, selected.unavailable, len(content), samples, plan)
	}
}
