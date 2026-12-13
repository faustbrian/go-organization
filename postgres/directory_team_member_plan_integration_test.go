//go:build integration

package postgres_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// These are warm, serial, synthetic native-schema measurements, not production
// concurrency or latency predictions. No planner switches or new indexes hide
// the incremental cost of the optional member provenance boundary.
func TestDirectoryTeamMemberNativeQueryPlans(t *testing.T) {
	f, repo, scope := directoryTeamInventoryFixture(t)
	installDirectoryTeamMemberMigration(t, f)
	conn, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	keys := []any{string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ConnectionID)}
	for _, seed := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
 SELECT tenant,'member-plan-org-'||n,'member-plan-org-'||n,'Member plan neighbor','active',1,1,1
 FROM unnest(ARRAY['org-test-basic','org-test-scope','org-test-target']) tenant CROSS JOIN generate_series(1,400) n`, nil},
		{`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT tenant_id,organization_id,'member-plan-provider-'||n,11,13,true
 FROM organization.organizations CROSS JOIN generate_series(1,3) n WHERE organization_id LIKE 'member-plan-org-%'`, nil},
		{`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT $1,$2,'member-plan-provider-'||n,11,13,true FROM generate_series(1,1000) n`, keys[:2]},
		{`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
 SELECT tenant_id,organization_id,'member','member','active',1,1 FROM organization.organizations WHERE organization_id LIKE 'member-plan-org-%'`, nil},
		{`INSERT INTO organization.team_identities(tenant_id,organization_id,team_id)
 SELECT tenant_id,organization_id,'engineering' FROM organization.organizations WHERE organization_id LIKE 'member-plan-org-%'`, nil},
		{`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT tenant_id,organization_id,'member-plan-provider-'||p,'connection','member-plan-group-'||lpad(n::text,5,'0'),'engineering','member',7,1,n=1
 FROM organization.organizations CROSS JOIN generate_series(1,3) p CROSS JOIN generate_series(1,4) n
 WHERE organization_id LIKE 'member-plan-org-%'`, nil},
		{`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT $1,$2,partition.provider,partition.connection,'member-plan-group-'||lpad(n::text,5,'0'),'engineering','member',7,1,n%9=0
 FROM (VALUES($3::text,$4::text,6000),($3,'member-plan-neighbor',6000),
 ('member-plan-provider-1',$4,6000),($3,'member-plan-sparse',4)) partition(provider,connection,total)
 CROSS JOIN LATERAL generate_series(1,partition.total) n`, keys},
		{`INSERT INTO organization.directory_team_role_grants
 (tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,'retained-role-member','historical-role',7,5,11,13,17
 FROM organization.directory_team_grants WHERE group_id LIKE 'member-plan-group-%'`, nil},
		{`INSERT INTO organization.directory_team_member_sources
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,member_resource_id,grant_version,organization_member_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,'member-resource-'||group_id,
 CASE WHEN connection_id='member-plan-sparse' AND group_id='member-plan-group-00002' THEN 6 ELSE 7 END,
 CASE WHEN connection_id='member-plan-sparse' AND group_id='member-plan-group-00003' THEN 2 ELSE 1 END,11,13,17
 FROM organization.directory_team_grants WHERE group_id LIKE 'member-plan-group-%'
 AND NOT(connection_id='member-plan-sparse' AND group_id='member-plan-group-00004')`, nil},
		{`ANALYZE organization.organizations; ANALYZE organization.provider_role_sources;
 ANALYZE organization.directory_team_grants; ANALYZE organization.directory_team_role_grants;
 ANALYZE organization.directory_team_member_sources; SET statement_timeout='2s'; SET lock_timeout='1s'`, nil},
	} {
		if _, err := conn.Exec(f.ctx, seed.query, seed.args...); err != nil {
			t.Fatal("seed native member provenance distribution", err)
		}
	}
	var engine, columns, indexes string
	var parents, members, roles int64
	if err := conn.QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='organization' AND table_name IN ('directory_team_grants','directory_team_role_grants','directory_team_member_sources')),
 (SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='organization' AND tablename IN ('directory_team_grants','directory_team_role_grants','directory_team_member_sources')),
 (SELECT count(*) FROM organization.directory_team_grants),
 (SELECT count(*) FROM organization.directory_team_member_sources),
 (SELECT count(*) FROM organization.directory_team_role_grants)`).Scan(&engine, &columns, &indexes, &parents, &members, &roles); err != nil {
		t.Fatal("describe real member provenance schema", err)
	}
	if parents != 32404 || members != 32403 || roles != parents {
		t.Fatal("unexpected dense provenance distribution", parents, members, roles)
	}
	t.Logf("%s; 3 tenants/400 organizations/3 providers each with 4 distributed parents, plus 1001 selected-organization providers; parents=%d members=%d roles=%d; selected/neighbor/provider partitions each 6000, sparse 4; columns=%s; indexes=%s", engine, parents, members, roles, columns, indexes)
	parentKeys := []string{"tenant_id", "organization_id", "provider_id", "connection_id"}
	fullKeys := append(append([]string(nil), parentKeys...), "group_id", "team_id", "user_id")
	for _, tc := range []struct {
		name, connection string
		generation       uint64
		parents, probes  int
		returned         int
		complete, denied bool
	}{
		{name: "sparse matched stale-parent stale-member and absent", connection: "member-plan-sparse", generation: scope.SourceGeneration, parents: 4, probes: 4, returned: 4, complete: true},
		{name: "empty", connection: "member-plan-empty", generation: scope.SourceGeneration, complete: true},
		{name: "dense overflow has no provenance probes", connection: string(scope.ConnectionID), generation: scope.SourceGeneration, parents: 129},
		{name: "denied dense has no provenance probes", connection: string(scope.ConnectionID), generation: scope.SourceGeneration + 1, denied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const limit = 128
			args := []any{keys[0], keys[1], keys[2], tc.connection, strconv.FormatUint(tc.generation, 10), strconv.FormatUint(scope.MappingVersion, 10), limit}
			selected := scope
			selected.ConnectionID, selected.SourceGeneration = organization.ID(tc.connection), tc.generation
			for sample := range 3 {
				plan, access, wire := directoryTeamMemberNativePlan(t, f, conn.Conn(), organizationpg.DirectoryTeamMemberInventoryPlanSQL, args)
				if plan.examined() > float64(tc.parents+2*tc.probes+4) || plan.Reads+plan.Hits > 512 || activeDirectoryInventoryScan(plan, "Seq Scan") {
					t.Fatalf("member inventory traversed unrelated history: %s", wire)
				}
				if !access.exactIndex("provider_role_sources_pkey", parentKeys[:3]) ||
					(!tc.denied && !access.exactIndex("directory_team_grants_pkey", parentKeys)) ||
					(tc.probes > 0 && !access.exactIndex("directory_team_member_sources_pkey", fullKeys)) ||
					directoryInventoryIndexLoops(plan, "directory_team_member_sources_pkey") != float64(tc.probes) ||
					directoryInventoryIndexLoops(plan, "directory_team_role_grants_pkey") != float64(tc.probes) {
					t.Fatalf("member inventory lost its admitted full-key probe boundary: %s", wire)
				}
				start := time.Now()
				got, err := repo.ObserveDirectoryTeamMemberInventory(f.ctx, selected, limit)
				elapsed := time.Since(start)
				if (tc.denied && !errors.Is(err, organization.ErrForbidden)) || (!tc.denied && err != nil) || got.Complete != tc.complete || len(got.Entries) != tc.returned || (!tc.complete && got.Entries != nil) {
					t.Fatal("owning API disclosed a prefix or wrong disposition", err)
				}
				for i, entry := range got.Entries {
					want := organizationpg.DirectoryTeamMemberSource{}
					if i == 0 {
						want = organizationpg.DirectoryTeamMemberSource{Scope: entry.Parent.Scope, MemberResourceID: "member-resource-member-plan-group-00001", ProviderVersion: 11, MappingVersion: 13, ConnectionVersion: 17}
					}
					if entry.Source != want || entry.Parent.Version != 7 || entry.Parent.MemberVersion != 1 || string(entry.Parent.Scope.GroupID) != "member-plan-group-0000"+strconv.Itoa(i+1) {
						t.Fatal("inventory lent stale or absent provenance to a parent")
					}
				}
				t.Logf("trial=%d returned=%d provenance-probes=%d examined=%.0f buffers=%d API=%v", sample+1, tc.returned, tc.probes, plan.examined(), plan.Hits+plan.Reads, elapsed)
			}
		})
	}
	t.Run("generic cached inventory dense overflow", func(t *testing.T) {
		tx, err := conn.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(f.ctx)
		// This controlled diagnostic covers the generic-plan possibility of the
		// pool's cached Query path; it does not assert production chooses it.
		if _, err := tx.Exec(f.ctx, "SET LOCAL plan_cache_mode=force_generic_plan"); err != nil {
			t.Fatal(err)
		}
		const name = "member_inventory_generic_density"
		query := organizationpg.DirectoryTeamMemberInventoryPlanSQL
		bindings, err := tx.Conn().Prepare(f.ctx, name, query)
		if err != nil {
			t.Fatal("prepare actual cached inventory query", err)
		}
		args := append(append([]any(nil), keys...), strconv.FormatUint(scope.SourceGeneration, 10), strconv.FormatUint(scope.MappingVersion, 10), 128)
		var encoded pgx.ExtendedQueryBuilder
		if err := encoded.Build(tx.Conn().TypeMap(), bindings, args); err != nil {
			t.Fatal("encode cached inventory native parameters", err)
		}
		result := tx.Conn().PgConn().ExecPrepared(f.ctx, name, encoded.ParamValues, encoded.ParamFormats, nil)
		rows := pgx.RowsFromResultReader(tx.Conn().TypeMap(), result)
		values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]any, error) { return row.Values() })
		if err != nil || len(values) != 1 || len(values[0]) < 3 || values[0][0] != true || values[0][1] != true || values[0][2] != false {
			t.Fatal("generic cached overflow disclosed a parent prefix", err, values)
		}
		// EXECUTE's literals are coerced to the already prepared native types.
		// The actual execution above uses those same types through pgx bindings.
		literals := make([]string, len(args))
		for i, arg := range args {
			value, ok := arg.(string)
			if !ok {
				limit, ok := arg.(int)
				if !ok {
					t.Fatalf("unexpected inventory parameter %T", arg)
				}
				value = strconv.Itoa(limit)
			}
			literals[i] = "'" + strings.ReplaceAll(value, "'", "''") + "'"
		}
		rows, err = tx.Query(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE "+pgx.Identifier{name}.Sanitize()+"("+strings.Join(literals, ",")+")")
		if err != nil {
			t.Fatal("inspect cached generic inventory plan", err)
		}
		plan, access, wire := directoryTeamMemberDecodePlan(t, rows)
		if plan.examined() > 133 || plan.Hits+plan.Reads > 512 || activeDirectoryInventoryScan(plan, "Seq Scan") ||
			!access.exactIndex("directory_team_grants_pkey", parentKeys) ||
			directoryInventoryIndexLoops(plan, "directory_team_member_sources_pkey") != 0 ||
			directoryInventoryIndexLoops(plan, "directory_team_role_grants_pkey") != 0 {
			t.Fatalf("generic cached inventory traversed history or probed overflow provenance: %s", wire)
		}
		t.Logf("generic possibility only; query=%s Go bindings=%v OIDs=%v formats=%v examined=%.0f buffers=%d", query, args, bindings.ParamOIDs, encoded.ParamFormats, plan.examined(), plan.Hits+plan.Reads)
	})
	for _, tc := range []struct {
		name, group, connection string
		write, present          bool
	}{
		{name: "dense conflict upsert", group: "member-plan-group-06000", write: true, present: true},
		{name: "sparse new provenance upsert", group: "member-plan-group-00004", connection: "member-plan-sparse", write: true},
		{name: "dense final share lock", group: "member-plan-group-06000", present: true},
		{name: "missing final share lock", group: "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			point := append(append([]any(nil), keys...), tc.group, "engineering", "member")
			if tc.connection != "" {
				point[3] = tc.connection
			}
			query, args := organizationpg.DirectoryTeamMemberRowPlanSQL, point
			if tc.write {
				query = organizationpg.DirectoryTeamMemberUpsertPlanSQL
				args = append(append([]any(nil), point...), "new-member-resource", "7", "1", "11", "13", "17")
			}
			for sample := range 3 {
				tx, err := conn.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = tx.Rollback(f.ctx) })
				plan, access, wire := directoryTeamMemberPointPlan(t, f, tx.Conn(), query, args)
				if plan.examined() > 2 || plan.Hits+plan.Reads > 128 || activeDirectoryInventoryScan(plan, "Seq Scan") {
					t.Fatalf("point write/final lock read outside its one-row boundary: %s", wire)
				}
				if tc.write {
					if !strings.Contains(string(wire), `"directory_team_member_sources_pkey"`) {
						t.Fatalf("upsert lost its existing full-key conflict arbiter: %s", wire)
					}
				} else if !access.exactIndex("directory_team_member_sources_pkey", fullKeys) || directoryInventoryIndexLoops(plan, "directory_team_member_sources_pkey") != 1 {
					t.Fatalf("final share lock lost the complete existing key: %s", wire)
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				tx, err = conn.Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = tx.Rollback(f.ctx) })
				start := time.Now()
				rows := directoryTeamMemberPointRows(t, f, tx.Conn(), query, args)
				values, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([]any, error) { return row.Values() })
				elapsed := time.Since(start)
				if err != nil {
					t.Fatal("sample native point result", err)
				}
				if tc.write {
					if rows.CommandTag().RowsAffected() != 1 {
						t.Fatal("point upsert did not affect exactly one source")
					}
				} else {
					var want [][]any
					if tc.present {
						want = [][]any{{"member-resource-" + tc.group, "7", "1", "11", "13", "17"}}
					}
					if (tc.present && !reflect.DeepEqual(values, want)) || (!tc.present && len(values) != 0) {
						t.Fatal("final share lock returned wrong exact source", values)
					}
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				t.Logf("trial=%d examined=%.0f buffers=%d client Work-profile point=%v (includes encoding, excludes connection/transaction acquisition)", sample+1, plan.examined(), plan.Hits+plan.Reads, elapsed)
			}
		})
	}
}

func directoryTeamMemberNativeRows(t *testing.T, f *orgFixture, conn *pgx.Conn, query string, args []any) pgx.Rows {
	t.Helper()
	nativeQuery := strings.TrimPrefix(query, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ")
	bindings, err := conn.Prepare(f.ctx, "", nativeQuery)
	if err != nil {
		t.Fatal("describe actual member provenance statement", err)
	}
	var encoded pgx.ExtendedQueryBuilder
	if err := encoded.Build(conn.TypeMap(), bindings, args); err != nil {
		t.Fatal("encode actual Go bindings", err)
	}
	t.Logf("query=%s; Go bindings=%v; PostgreSQL OIDs=%v formats=%v", query, args, bindings.ParamOIDs, encoded.ParamFormats)
	result := conn.PgConn().ExecParams(f.ctx, query, encoded.ParamValues, bindings.ParamOIDs, encoded.ParamFormats, nil)
	return pgx.RowsFromResultReader(conn.TypeMap(), result)
}

func directoryTeamMemberNativePlan(t *testing.T, f *orgFixture, conn *pgx.Conn, query string, args []any) (directoryMembershipPlan, directoryTeamRoleAttributionIndexPlan, []byte) {
	t.Helper()
	rows := directoryTeamMemberNativeRows(t, f, conn, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args)
	return directoryTeamMemberDecodePlan(t, rows)
}

func directoryTeamMemberPointRows(t *testing.T, f *orgFixture, conn *pgx.Conn, query string, args []any) pgx.Rows {
	t.Helper()
	values, oids, formats := make([][]byte, len(args)), make([]uint32, len(args)), make([]int16, len(args))
	codecs := pgtype.NewMap()
	for i, arg := range args {
		value, ok := arg.(string)
		if !ok {
			t.Fatalf("Work point parameter %d must be a Go string, got %T", i+1, arg)
		}
		oids[i], formats[i] = pgtype.TextOID, pgtype.BinaryFormatCode
		encoded, err := codecs.Encode(oids[i], formats[i], value, make([]byte, 0))
		if err != nil {
			t.Fatal("encode actual Work string binding", err)
		}
		values[i] = encoded
	}
	// Work.Exec and Work.Query share encodeWorkParameters: Go strings remain
	// binary text OID 25, even where SQL casts an epoch into a numeric domain.
	t.Logf("Work Exec/Query profile query=%s; Go string bindings=%v; PostgreSQL OIDs=%v formats=%v", query, args, oids, formats)
	result := conn.PgConn().ExecParams(f.ctx, query, values, oids, formats, nil)
	return pgx.RowsFromResultReader(conn.TypeMap(), result)
}

func directoryTeamMemberPointPlan(t *testing.T, f *orgFixture, conn *pgx.Conn, query string, args []any) (directoryMembershipPlan, directoryTeamRoleAttributionIndexPlan, []byte) {
	t.Helper()
	rows := directoryTeamMemberPointRows(t, f, conn, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args)
	return directoryTeamMemberDecodePlan(t, rows)
}

func directoryTeamMemberDecodePlan(t *testing.T, rows pgx.Rows) (directoryMembershipPlan, directoryTeamRoleAttributionIndexPlan, []byte) {
	t.Helper()
	wire, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[[]byte])
	if err != nil {
		t.Fatal("measure actual native member provenance statement", err)
	}
	var report []struct {
		Plan directoryMembershipPlan
		MS   float64 `json:"Execution Time"`
	}
	var access []struct {
		Plan directoryTeamRoleAttributionIndexPlan
	}
	if err := json.Unmarshal(wire, &report); err != nil || len(report) != 1 {
		t.Fatal("decode member provenance plan measurements", err)
	}
	if err := json.Unmarshal(wire, &access); err != nil || len(access) != 1 {
		t.Fatal("decode member provenance index conditions", err)
	}
	t.Logf("server=%.3fms plan=%s", report[0].MS, wire)
	return report[0].Plan, access[0].Plan, wire
}
