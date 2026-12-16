//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"sort"
	"strconv"
	"testing"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// These plans cover only the selected organization statement, not Directory
// admission, its source history, original Work selection or fragment Stage.
func TestPrivacyExportSubjectDirectoryCompanionBoundPlans(t *testing.T) {
	f := newOrgFixture(t,
		organizationpg.TeamMigrationSource{Version: 303},
		organizationpg.TeamLifecycleMigrationSource{Version: 304},
		organizationpg.DirectoryTeamGrantMigrationSource{Version: 305},
		organizationpg.DynamicRoleMigrationSource{Version: 306},
		organizationpg.TeamRoleBindingMigrationSource{Version: 307},
		organizationpg.DirectoryTeamRoleMigrationSource{Version: 308},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 309},
	)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.tenant_locks(tenant_id) VALUES('org-test-basic'),('org-test-scope')`); err != nil {
		t.Fatal(err)
	}
	seedMembershipSubjectPlanRows(t, f)
	installPrivacySubject(t, f)
	// Retained storage, not evidence that a writer admitted this role density.
	// Use the original subject-plan skew: 12,000/256 organizations, 320/256
	// memberships, a three-membership subject and a 513-row over-limit page.
	for _, statement := range []string{
		`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements)
 SELECT 'org-test-basic','subject-org-12000','noise-'||lpad(n::text,5,'0'),'Retained role',1,'deleted','[]' FROM generate_series(1,5000) n`,
		`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements)
 SELECT tenant_id,organization_id,'sparse-role','Retained role',1,'deleted','[]' FROM organization.organizations
 WHERE tenant_id='org-test-basic' AND organization_id IN('subject-org-00101','subject-org-00102','subject-org-00103')`,
		`INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state)
 SELECT tenant_id,organization_id,role_id,'owner',1,1,'removed' FROM organization.custom_roles`,
		`ANALYZE organization.organizations`,
		`ANALYZE organization.memberships`,
		`ANALYZE organization.role_bindings`,
		`ANALYZE organization.team_memberships`,
		`ANALYZE organization.team_role_bindings`,
		`ANALYZE organization.provider_role_grants`,
		`ANALYZE organization.directory_team_role_grants`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement); err != nil {
			t.Fatal("seed native companion query distribution", err)
		}
	}
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	var engine string
	if err := connection.QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	config := organizationpg.PrivacyExportSubjectConfig{MaximumMemberships: 512, MaximumBytes: 512 << 10}
	queryFor := func(paired bool) string {
		t.Helper()
		rows, err := connection.Query(f.ctx, organizationpg.PrivacyExportSubjectCatalogForTest)
		if err != nil {
			t.Fatal(err)
		}
		var query string
		if paired {
			query, err = organizationpg.PrivacyExportSubjectDirectoryCompanionQueryForTest(rows)
		} else {
			query, err = organizationpg.PrivacyExportSubjectQueryForTest(rows)
		}
		if err != nil {
			t.Fatal("native optional-role catalog did not select a statement", err)
		}
		return query
	}
	queries := [2]string{queryFor(false), queryFor(true)}
	type result struct {
		position uint64
		body     []byte
		denied   bool
	}
	read := func(branch int, args []any) result {
		t.Helper()
		query := queryFor(branch == 1)
		if query != queries[branch] {
			t.Fatal("catalog-to-read shape changed during measurement")
		}
		rows, err := connection.Query(f.ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}
		position, body, err := organizationpg.PrivacyExportSubjectReadForTest(rows, config)
		if err != nil && (position != 0 || body != nil) {
			t.Fatal("unavailable reader leaked partial data")
		}
		return result{position, body, err != nil}
	}
	for branch, query := range queries {
		description, err := connection.Conn().Prepare(f.ctx, "", query)
		if err != nil || len(description.ParamOIDs) != 4 {
			t.Fatal("describe real statement bindings", err)
		}
		t.Logf("engine=%s paired=%v OIDs=%v binding types=(string,string,nil-or-string,int32) SQL=%s", engine, branch == 1, description.ParamOIDs, query)
	}
	var sparseContent []byte
	for _, selected := range []struct {
		tenant, subject string
		memberships     int
		denied          bool
	}{
		{"org-test-basic", "second", 3, false},
		{"org-test-basic", "member", 320, false},
		{"org-test-scope", "member", 256, false},
		{"org-test-basic", "outsider", 0, false},
		{"org-test-basic", "owner", 513, true},
	} {
		args := []any{selected.tenant, selected.subject, nil, int32(config.MaximumMemberships + 1)}
		baseline := read(0, args)
		if baseline.denied != selected.denied || !baseline.denied && baseline.position == 0 {
			t.Fatal("unchanged default differs from native subject fixture")
		}
		var records []json.RawMessage
		if !baseline.denied {
			if len(baseline.body) > 0 && json.Unmarshal(baseline.body, &records) != nil || len(records) != 2*selected.memberships {
				t.Fatal("default result differs from the native subject partition")
			}
		}
		if selected.tenant == "org-test-basic" && selected.subject == "second" {
			sparseContent = baseline.body
		}
		for _, saved := range []bool{false, true} {
			if saved && baseline.denied {
				continue // An unavailable cut cannot supply a saved checkpoint.
			}
			if saved {
				args[2] = strconv.FormatUint(baseline.position, 10)
			}
			var samples [2][5]time.Duration
			for sample := -1; sample < 5; sample++ {
				// One unmeasured warmup, then alternate both native branches.
				for offset := 0; offset < 2; offset++ {
					branch := (sample + 1 + offset) % 2
					started := time.Now()
					actual := read(branch, args)
					elapsed := time.Since(started)
					if sample >= 0 {
						samples[branch][sample] = elapsed
					}
					if actual.denied != baseline.denied || actual.position != baseline.position || !bytes.Equal(actual.body, baseline.body) {
						t.Fatal("paired statement changed an equivalent default result")
					}
				}
			}
			for branch, query := range queries {
				var wire []byte
				if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query, args...).Scan(&wire); err != nil {
					t.Fatal(err)
				}
				var decoded []struct{ Plan privacySubjectPlanNode }
				if err := json.Unmarshal(wire, &decoded); err != nil || len(decoded) != 1 {
					t.Fatal("decode native measured plan", err)
				}
				if !bytes.Contains(wire, []byte(`"Index Name": "organization_membership_subject"`)) {
					t.Fatal("normal planner missed authenticated subject index", string(wire))
				}
				for _, bound := range []struct {
					relation string
					maximum  int
				}{
					{"organizations", selected.memberships},
					{"memberships", selected.memberships},
					{"role_bindings", selected.memberships * 65},
					{"team_memberships", selected.memberships * 65},
					{"team_role_bindings", selected.memberships * 65},
					{"provider_role_grants", selected.memberships * 65},
					{"directory_team_role_grants", 0},
				} {
					if examined := companionSubjectExamined(decoded[0].Plan, bound.relation); examined > float64(bound.maximum) {
						t.Fatalf("paired=%v %s examined %.0f rows for bound %d: %s", branch == 1, bound.relation, examined, bound.maximum, wire)
					}
				}
				ordered := samples[branch]
				sort.Slice(ordered[:], func(i, j int) bool { return ordered[i] < ordered[j] })
				t.Logf("scope=(%s,%s) paired=%v saved=%v returned_memberships=%d denied=%v bytes=%d catalog+query+transfer+canonical warm_samples=%v median_ns/op=%d range_ns/op=[%d,%d] plan=%s; isolated serial fixture, no production throughput or Stage claim",
					selected.tenant, selected.subject, branch == 1, saved, len(records)/2, baseline.denied, len(baseline.body), samples[branch], ordered[2].Nanoseconds(), ordered[0].Nanoseconds(), ordered[4].Nanoseconds(), wire)
			}
		}
	}
	// Populated Directory-role storage changes applicability: the default must
	// deny, while the paired organization's static projection remains unchanged.
	// Do not label their different results as an equivalent-workload speedup.
	for _, statement := range []string{
		`INSERT INTO organization.team_identities(tenant_id,organization_id,team_id)
 SELECT tenant_id,organization_id,'plan-team' FROM organization.organizations
 WHERE tenant_id='org-test-basic' AND organization_id IN('subject-org-00001','subject-org-00101')`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version)
 SELECT tenant_id,organization_id,team_id,'Synthetic directory plan team',1 FROM organization.team_identities`,
		`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,'plan-provider','plan-connection','dense-'||lpad(n::text,5,'0'),team_id,'owner',1,1,true
 FROM organization.team_identities CROSS JOIN generate_series(1,10000) n WHERE organization_id='subject-org-00001'`,
		`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,'plan-provider','plan-connection','sparse-group',team_id,'second',1,1,true
 FROM organization.team_identities WHERE organization_id='subject-org-00101'`,
		`INSERT INTO organization.directory_team_role_grants(tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,'native-resource','native-role-id',version,1,1,1,1
 FROM organization.directory_team_grants`,
		`ANALYZE organization.directory_team_grants`,
		`ANALYZE organization.directory_team_role_grants`,
	} {
		if _, err := connection.Exec(f.ctx, statement); err != nil {
			t.Fatal("seed retained Directory plan storage", err)
		}
	}
	directoryArgs := []any{"org-test-basic", "second", nil, int32(config.MaximumMemberships + 1)}
	if actual := read(0, directoryArgs); !actual.denied {
		t.Fatal("default reader silently omitted selected Directory roles")
	}
	paired := read(1, directoryArgs)
	if paired.denied || paired.position == 0 || !bytes.Equal(paired.body, sparseContent) {
		t.Fatal("delegated Directory roles changed the paired static projection")
	}
	var directoryRecords []json.RawMessage
	if err := json.Unmarshal(paired.body, &directoryRecords); err != nil || len(directoryRecords) != 6 {
		t.Fatal("paired query lost the three static memberships", err)
	}
	var directorySamples [5]time.Duration
	for sample := range directorySamples {
		started := time.Now()
		actual := read(1, directoryArgs)
		directorySamples[sample] = time.Since(started)
		if actual.denied || actual.position != paired.position || !bytes.Equal(actual.body, paired.body) {
			t.Fatal("paired static result changed with populated Directory storage")
		}
	}
	var directoryWire []byte
	if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+queries[1], directoryArgs...).Scan(&directoryWire); err != nil {
		t.Fatal(err)
	}
	var directoryDecoded []struct{ Plan privacySubjectPlanNode }
	if err := json.Unmarshal(directoryWire, &directoryDecoded); err != nil || len(directoryDecoded) != 1 {
		t.Fatal(err)
	}
	for _, bound := range []struct {
		relation string
		maximum  int
	}{{"memberships", 3}, {"organizations", 3}, {"role_bindings", 3 * 65}, {"directory_team_role_grants", 0}} {
		if examined := companionSubjectExamined(directoryDecoded[0].Plan, bound.relation); examined > float64(bound.maximum) {
			t.Fatalf("populated Directory case examined %.0f %s rows for bound %d", examined, bound.relation, bound.maximum)
		}
	}
	sort.Slice(directorySamples[:], func(i, j int) bool { return directorySamples[i] < directorySamples[j] })
	t.Logf("paired=true directory_role_rows=10001 selected_directory_roles=1 static_memberships=3 median_ns/op=%d range_ns/op=[%d,%d] plan=%s; default denied, not an equivalent speed comparison",
		directorySamples[2].Nanoseconds(), directorySamples[0].Nanoseconds(), directorySamples[4].Nanoseconds(), directoryWire)
	if _, err := connection.Exec(f.ctx, `DELETE FROM organization.directory_team_role_grants WHERE tenant_id='org-test-basic' AND organization_id='subject-org-00101' AND user_id='second'`); err != nil {
		t.Fatal("remove delegated-role denial before isolating static-role guard", err)
	}
	// Both branches must still deny an inconclusive static-role prefix. The
	// selected directory branch delegates only Directory-role absence.
	for _, statement := range []string{
		`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements)
 SELECT 'org-test-basic','subject-org-00101','dense-'||lpad(n::text,3,'0'),'Retained role',1,'deleted','[]' FROM generate_series(1,65) n`,
		`INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state)
 SELECT tenant_id,organization_id,role_id,'owner',1,1,'removed' FROM organization.custom_roles
 WHERE tenant_id='org-test-basic' AND organization_id='subject-org-00101' AND role_id LIKE 'dense-%'`,
		`ANALYZE organization.role_bindings`,
	} {
		if _, err := connection.Exec(f.ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	args := []any{"org-test-basic", "second", nil, int32(config.MaximumMemberships + 1)}
	for branch, query := range queries {
		if actual := read(branch, args); !actual.denied {
			t.Fatal("inconclusive static-role prefix became complete data")
		}
		var wire []byte
		if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query, args...).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		var decoded []struct{ Plan privacySubjectPlanNode }
		if err := json.Unmarshal(wire, &decoded); err != nil || len(decoded) != 1 {
			t.Fatal(err)
		}
		if examined := companionSubjectExamined(decoded[0].Plan, "role_bindings"); examined > 3*65 {
			t.Fatalf("static prefix examined %.0f bindings instead of at most 65 per membership", examined)
		}
		if !bytes.Contains(wire, []byte(`"Index Name": "role_bindings_pkey"`)) {
			t.Fatal("normal planner missed retained-role PK probe", string(wire))
		}
		t.Logf("paired=%v dense static prefix unavailable; role cap=65 per membership plan=%s", branch == 1, wire)
	}
}

func companionSubjectExamined(node privacySubjectPlanNode, relation string) float64 {
	var examined float64
	if node.Relation == relation {
		examined = (node.Rows + node.Filtered + node.Rechecks) * node.Loops
	}
	for _, child := range node.Plans {
		examined += companionSubjectExamined(child, relation)
	}
	return examined
}
