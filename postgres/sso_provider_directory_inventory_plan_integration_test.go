//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The real optional guards and concurrent partial indexes come from the owning
// fixture. This synthetic local corpus measures preparation SQL and its owning
// read, not production contention or authority to acknowledge empty inventory.
func TestSSOProviderDirectoryInventoryRepresentativePlans(t *testing.T) {
	f, repository, scope := providerDirectoryInventoryFixture(t)
	tenant, org := string(scope.TenantID), string(scope.OrganizationID)
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	for _, statement := range []string{
		`INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
 VALUES($1,'inventory-other-org','inventory-other-org','Other inventory organization','active',1,1,1),
 ('org-test-scope',$2,'inventory-foreign-tenant','Foreign inventory tenant','active',1,1,1)`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
 VALUES($1,'inventory-other-org','member','member','active',1,1),('org-test-scope',$2,'member','member','active',1,1)`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version)
 VALUES($1,'inventory-other-org','engineering','Inventory team',1),('org-test-scope',$2,'engineering','Inventory team',1)`,
		`CREATE TEMP TABLE provider_inventory_plan_rows AS
 WITH population AS (
 SELECT $1::text tenant_id,$2::text organization_id,p.provider_id,n,n>p.total-p.active_count active
 FROM (VALUES('inventory-dense',8000,65),('inventory-sparse',1000,3),('inventory-empty',8000,0)) p(provider_id,total,active_count)
 CROSS JOIN LATERAL generate_series(1,p.total) n
 UNION ALL SELECT s.tenant_id,s.organization_id,'inventory-dense',n,true
 FROM (VALUES($1::text,'inventory-other-org'),('org-test-scope',$2::text)) s(tenant_id,organization_id) CROSS JOIN generate_series(1,128) n
 UNION ALL SELECT $1,$2,'inventory-noise-'||n,n,true FROM generate_series(1,2048) n
 ) SELECT tenant_id,organization_id,provider_id,'inventory-'||lpad(n::text,5,'0') connection_id,
 'group-'||lpad(n::text,5,'0') group_id,'resource-'||lpad(n::text,5,'0') resource_id,active FROM population`,
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT DISTINCT tenant_id,organization_id,provider_id,1,3,true FROM provider_inventory_plan_rows`,
		`INSERT INTO organization.directory_membership_grants
 (tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
 SELECT tenant_id,organization_id,'member',1,provider_id,connection_id,resource_id,7,active FROM provider_inventory_plan_rows`,
		`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,provider_id,connection_id,group_id,'engineering','member',7,1,active FROM provider_inventory_plan_rows`,
	} {
		var args []any
		if strings.Contains(statement, "$1") {
			args = []any{tenant, org}
		}
		if _, err := connection.Exec(f.ctx, statement, args...); err != nil {
			t.Fatal("populate pre-deletion native inventory distribution", err)
		}
	}
	cascade, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Exec(f.ctx, `SELECT organization.project_provider_role_source_deletion(tenant_id,organization_id,provider_id,2,3,$1)
 FROM (SELECT DISTINCT tenant_id,organization_id,provider_id FROM provider_inventory_plan_rows WHERE provider_id NOT LIKE 'inventory-noise-%') selected`, cascade); err != nil {
		t.Fatal("admit exact tombstones only after ordinary grant writes committed", err)
	}
	if _, err := connection.Exec(f.ctx, `ANALYZE organization.provider_role_sources; ANALYZE organization.directory_membership_grants; ANALYZE organization.directory_team_grants; SET statement_timeout='2s'; SET lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var sources, memberships, teams int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='organization' AND table_name IN ('provider_role_sources','directory_membership_grants','directory_team_grants')),
 (SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='organization' AND tablename IN ('provider_role_sources','directory_membership_grants','directory_team_grants')),
 (SELECT count(*) FROM organization.provider_role_sources),(SELECT count(*) FROM organization.directory_membership_grants),
 (SELECT count(*) FROM organization.directory_team_grants)`).Scan(&engine, &columns, &indexes, &sources, &memberships, &teams); err != nil {
		t.Fatal(err)
	}
	if sources != 2056 || memberships != 19307 || teams != 19308 {
		t.Fatalf("unexpected populated distribution: sources=%d memberships=%d teams=%d", sources, memberships, teams)
	}
	t.Logf("isolated %s; sources=%d memberships=%d teams=%d; each inventory has dense=8000 with 65 late active rows, sparse=1000 with three active, empty=8000 retained inactive; 256 exact-provider foreign-scope active rows and 2048 active noise providers; fresh statistics, normal planner, warm serial samples, no concurrent load; columns=%s; indexes=%s", engine, sources, memberships, teams, columns, indexes)
	queries := organizationpg.SSOProviderDirectoryInventoryPlanSQL()
	rowValues := func(row pgx.CollectableRow) ([]any, error) { return row.Values() }
	measure := func(t *testing.T, name, query string, args []any, want [][]any, requiredIndex string, bound int) {
		t.Helper()
		if query == "" {
			t.Fatal("missing actual inventory SQL", name)
		}
		description, err := connection.Conn().Prepare(f.ctx, "", query)
		if err != nil {
			t.Fatal("describe actual Raw pgx inventory query", err)
		}
		var bindings pgx.ExtendedQueryBuilder
		if err := bindings.Build(connection.Conn().TypeMap(), description, args); err != nil {
			t.Fatal("encode actual Raw pgx inventory arguments", err)
		}
		queryRows := func(statement string) pgx.Rows {
			return pgx.RowsFromResultReader(connection.Conn().TypeMap(), connection.Conn().PgConn().ExecParams(f.ctx, statement, bindings.ParamValues, description.ParamOIDs, bindings.ParamFormats, nil))
		}
		wire, err := pgx.CollectExactlyOneRow(queryRows("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query), pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal("explain exact typed inventory query", err)
		}
		var report []struct {
			Plan directoryMembershipPlan
			MS   float64 `json:"Execution Time"`
		}
		var access []struct {
			Plan directoryTeamRoleAttributionIndexPlan
		}
		if err := json.Unmarshal(wire, &report); err != nil || len(report) != 1 {
			t.Fatal("decode native inventory plan", err)
		}
		if err := json.Unmarshal(wire, &access); err != nil || len(access) != 1 {
			t.Fatal("decode native inventory index conditions", err)
		}
		plan := report[0].Plan
		if plan.examined() > float64(bound) || plan.Hits+plan.Reads > 512 || !access[0].Plan.exactIndex(requiredIndex, []string{"tenant_id", "organization_id", "provider_id"}) || strings.Contains(string(wire), `"Node Type": "Seq Scan"`) || strings.Contains(string(wire), `"Node Type": "Sort"`) {
			t.Fatalf("inventory examined unrelated retained rows or lost its ordered scoped index: %s", wire)
		}
		types := make([]string, len(args))
		for i, arg := range args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		t.Logf("query=%s actual SQL=%s Go-types=%v PostgreSQL-OIDs=%v formats=%v bindings=%v returned=%d examined=%.0f buffers=%d server=%.3fms plan=%s", name, query, types, description.ParamOIDs, bindings.ParamFormats, args, len(want), plan.examined(), plan.Hits+plan.Reads, report[0].MS, wire)
		var samples [3]time.Duration
		for sample := range samples {
			started := time.Now()
			got, err := pgx.CollectRows(queryRows(query), rowValues)
			samples[sample] = time.Since(started)
			if err != nil || len(got) != len(want) {
				t.Fatal("inventory returned wrong exact row count", name, len(got), len(want), err)
			}
			for i := range want {
				if !reflect.DeepEqual(got[i], want[i]) {
					t.Fatal("inventory changed ordered exact target and retained versions", name, got[i], want[i])
				}
			}
		}
		slices.Sort(samples[:])
		t.Logf("query=%s three warm native round trips p50=%s max=%s; transfer/decoding included; setup/acquisition/EXPLAIN excluded", name, samples[1], samples[2])
	}
	measureWork := func(name, query string, args []any, want [][]any, requiredIndex string) {
		t.Helper()
		if query == "" {
			t.Fatal("missing actual protected inventory SQL", name)
		}
		codecs := pgtype.NewMap()
		values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
		for i, arg := range args {
			switch arg.(type) {
			case string:
				oids[i] = pgtype.TextOID
			case []byte:
				oids[i] = pgtype.ByteaOID
			case int64:
				oids[i] = pgtype.Int8OID
			default:
				t.Fatalf("unexpected protected inventory Work scalar %T", arg)
			}
			formats[i] = pgtype.BinaryFormatCode
			var err error
			values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
			if err != nil {
				t.Fatal("encode actual protected inventory Work scalar", err)
			}
		}
		queryRows := func(statement string) pgx.Rows {
			return pgx.RowsFromResultReader(codecs, connection.Conn().PgConn().ExecParams(f.ctx, statement, values, oids, formats, nil))
		}
		wire, err := pgx.CollectExactlyOneRow(queryRows("EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query), pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal("explain actual protected inventory statement", name, err)
		}
		var report []struct {
			Plan directoryMembershipPlan
			MS   float64 `json:"Execution Time"`
		}
		var access []struct {
			Plan directoryTeamRoleAttributionIndexPlan
		}
		if err := json.Unmarshal(wire, &report); err != nil || len(report) != 1 {
			t.Fatal("decode protected inventory plan", err)
		}
		plan := report[0].Plan
		if requiredIndex == "" {
			for _, relation := range []string{"directory_membership_grants", "directory_team_grants", "provider_role_sources"} {
				if strings.Contains(string(wire), `"Relation Name": "`+relation+`"`) {
					t.Fatal("installation catalog check scanned directory history", name, relation)
				}
			}
			if plan.examined() > 1024 || plan.Hits+plan.Reads > 1024 {
				t.Fatal("installation check exceeded bounded catalog work", name, string(wire))
			}
		} else {
			if err := json.Unmarshal(wire, &access); err != nil || len(access) != 1 {
				t.Fatal("decode protected inventory access path", err)
			}
			if plan.examined() > 1 || plan.Hits+plan.Reads > 512 || !access[0].Plan.exactIndex(requiredIndex, []string{"tenant_id", "organization_id", "provider_id"}) || strings.Contains(string(wire), `"Node Type": "Seq Scan"`) || strings.Contains(string(wire), `"Node Type": "Sort"`) {
				t.Fatal("protected one-row inventory probe traversed retained history", name, string(wire))
			}
		}
		t.Logf("protected query=%s actual SQL=%s Work OIDs=%v binary formats=%v; strings retain text OID25 including numeric casts, cascade bytea17, page int64 OID20; returned=%d examined=%.0f server=%.3fms plan=%s", name, query, oids, formats, len(want), plan.examined(), report[0].MS, wire)
		var samples [3]time.Duration
		for sample := range samples {
			started := time.Now()
			got, err := pgx.CollectRows(queryRows(query), rowValues)
			samples[sample] = time.Since(started)
			if err != nil || len(got) != len(want) {
				t.Fatal("protected inventory returned wrong exact cardinality", name, len(got), len(want), err)
			}
			for i := range want {
				if !reflect.DeepEqual(got[i], want[i]) {
					t.Fatal("protected inventory returned wrong exact fact", name, got[i], want[i])
				}
			}
		}
		t.Logf("protected query=%s three warm native round trips=%v; decoding/transfer included, binding/setup/acquisition/EXPLAIN excluded; no coordinator or authority-cost claim", name, samples)
	}
	measureWork("installation/all-guards-and-indexes", queries["installation"], nil, [][]any{{true}}, "")
	tx, err := connection.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(f.ctx) })
	if _, err := tx.Exec(f.ctx, `ALTER TABLE organization.directory_team_grants DISABLE TRIGGER organization_directory_team_provider_inventory_guard`); err != nil {
		t.Fatal("isolate missing installation guard inside rollback-only transaction", err)
	}
	measureWork("installation/disabled-team-guard", queries["installation"], nil, [][]any{{false}}, "")
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal("restore the transactionally disabled installation guard", err)
	}
	measureWork("installation/guard-restored", queries["installation"], nil, [][]any{{true}}, "")
	sourceArgs := []any{tenant, org, "inventory-dense", cascade, "2", "3"}
	measure(t, "source/exact", queries["source"], sourceArgs, [][]any{{int32(1)}}, "provider_role_sources_pkey", 1)
	measureWork("source/exact", queries["source"], sourceArgs, [][]any{{int32(1)}}, "provider_role_sources_pkey")
	for _, miss := range []struct {
		name  string
		index int
		value any
	}{
		{"tenant", 0, "absent"}, {"organization", 1, "absent"}, {"provider", 2, "absent"},
		{"active-source", 2, "inventory-noise-1"}, {"cascade", 3, bytes.Repeat([]byte{0x74}, 16)},
		{"generation", 4, "3"}, {"mapping", 5, "4"},
	} {
		args := slices.Clone(sourceArgs)
		args[miss.index] = miss.value
		measure(t, "source/"+miss.name, queries["source"], args, nil, "provider_role_sources_pkey", 1)
		measureWork("source/"+miss.name, queries["source"], args, nil, "provider_role_sources_pkey")
	}
	for _, item := range []struct{ name, index string }{
		{"membership", "organization_directory_membership_provider_inventory"},
		{"team", "organization_directory_team_provider_inventory"},
	} {
		for _, tc := range []struct {
			name, tenant, org, provider string
			limit                       int
		}{
			{"dense-maximum", tenant, org, "inventory-dense", 65},
			{"dense-minimum", tenant, org, "inventory-dense", 1},
			{"sparse", tenant, org, "inventory-sparse", 65},
			{"retained-empty", tenant, org, "inventory-empty", 65},
			{"foreign-organization", tenant, "inventory-other-org", "inventory-dense", 65},
			{"foreign-tenant", "org-test-scope", org, "inventory-dense", 65},
			{"absent-provider", tenant, org, "absent", 65},
			{"absent-organization", tenant, "absent", "inventory-dense", 65},
		} {
			args := []any{tc.tenant, tc.org, tc.provider, tc.limit}
			expectedSQL := `SELECT 'member'::text,'1'::text,connection_id,resource_id,'7'::text FROM provider_inventory_plan_rows WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND active ORDER BY connection_id LIMIT $4`
			if item.name == "team" {
				expectedSQL = `SELECT connection_id,group_id,'engineering'::text,'member'::text,'7'::text,'1'::text FROM provider_inventory_plan_rows WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND active ORDER BY connection_id,group_id LIMIT $4`
			}
			rows, err := connection.Query(f.ctx, expectedSQL, args...)
			if err != nil {
				t.Fatal(err)
			}
			want, err := pgx.CollectRows(rows, rowValues)
			if err != nil {
				t.Fatal(err)
			}
			measure(t, item.name+"/"+tc.name, queries[item.name], args, want, item.index, tc.limit)
		}
	}
	selected := scope
	selected.ProviderID = "inventory-dense"
	selected.SourceGeneration, selected.MappingVersion = 2, 3
	measureOwner := func(s organizationpg.SSOProviderDirectoryInventoryScope, limit uint16, wantTeams, wantMemberships int, more bool) {
		t.Helper()
		var samples [3]time.Duration
		for sample := range samples {
			started := time.Now()
			page, err := repository.ObserveSSOProviderDirectoryInventory(f.ctx, s, limit)
			samples[sample] = time.Since(started)
			if err != nil || len(page.Teams) != wantTeams || len(page.Memberships) != wantMemberships || page.More != more {
				t.Fatal("owning inventory read lost its team-first bounded lookahead", s.ProviderID, len(page.Teams), len(page.Memberships), page.More, err)
			}
		}
		t.Logf("owning preparation provider=%s limit=%d teams=%d memberships=%d more=%v; three warm samples=%v include pooled acquisition and complete query composition", s.ProviderID, limit, wantTeams, wantMemberships, more, samples)
	}
	measureOwner(selected, 64, 64, 0, true)
	sparseScope := selected
	sparseScope.ProviderID = "inventory-sparse"
	measureOwner(sparseScope, 64, 3, 3, false)
	measureOwner(sparseScope, 4, 3, 1, true)
	protectedArgs := []any{tenant, org, "inventory-dense", int64(1)}
	firstMembership := [][]any{{"member", "1", "inventory-07936", "resource-07936", "7"}}
	firstTeam := [][]any{{"inventory-07936", "group-07936", "engineering", "member", "7", "1"}}
	measureWork("team/active-prefix-defers-exhaustion", queries["team"], protectedArgs, firstTeam, "organization_directory_team_provider_inventory")
	measureWork("membership/active-prefix-defers-exhaustion", queries["membership"], protectedArgs, firstMembership, "organization_directory_membership_provider_inventory")
	for _, item := range []struct{ name, table, index string }{
		{"team", "directory_team_grants", "organization_directory_team_provider_inventory"},
		{"membership", "directory_membership_grants", "organization_directory_membership_provider_inventory"},
	} {
		if tag, err := connection.Exec(f.ctx, "UPDATE organization."+item.table+" SET active=false,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND active", tenant, org, "inventory-dense"); err != nil || tag.RowsAffected() != 65 {
			t.Fatal("retire only the exact dense active prefix under real guards", item.name, err)
		}
		// Do not vacuum or analyze away the just-retired index entries: the
		// immediate same-scope tail must stay physically bounded too.
		measure(t, item.name+"/same-scope-just-retired-tail", queries[item.name], []any{tenant, org, "inventory-dense", 65}, nil, item.index, 65)
		measureWork(item.name+"/same-scope-protected-empty-tail", queries[item.name], protectedArgs, nil, item.index)
		if item.name == "team" {
			measureOwner(selected, 64, 0, 64, true)
			measureWork("membership/still-defers-after-team-retirement", queries["membership"], protectedArgs, firstMembership, "organization_directory_membership_provider_inventory")
		} else {
			measureOwner(selected, 64, 0, 0, false)
		}
	}
	var retained int64
	if err := connection.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='inventory-dense')+(SELECT count(*) FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='inventory-dense')`, tenant, org).Scan(&retained); err != nil || retained != 16000 {
		t.Fatal("empty inventory erased its retained same-scope history", retained, err)
	}
	t.Log("owning preparation uses source+65-team page (two statements), or source+team+remaining-membership lookahead (three); same-scope exhausted observation retains all 16000 grants and uses three statements; no protected-exhaustion or signed acknowledgement claim")
}
