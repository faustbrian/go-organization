//go:build integration

package postgres_test

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
)

func TestDirectoryTeamRoleInventoryPageNativeQueryPlans(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	assertDirectoryTeamRoleOnlyStorage(t, f)
	reader := directoryTeamRolePageReader(t, repo)
	conn, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	keys := []any{string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID)}
	for _, seed := range []struct {
		statement string
		args      []any
	}{
		{`INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
 SELECT $1,'role-page-plan-org-'||n,'role-page-plan-org-'||n,'Inventory neighbor','active',1,1,1 FROM generate_series(1,1000) n`, keys[:1]},
		{`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT $1,$2,'role-page-plan-provider-'||n,11,13,true FROM generate_series(1,1000) n`, keys[:2]},
		{`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT $1,$2,$3,partition.connection,'plan-group-'||lpad(n::text,5,'0'),'engineering','member',7,1,n%9=0
 FROM (VALUES($4::text,4096),('plan-neighbor',4096),('plan-sparse',3)) partition(connection,total)
 CROSS JOIN LATERAL generate_series(1,partition.total) n`, keys},
		{`INSERT INTO organization.directory_team_role_grants
 (tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,'retained-member','historical-role',3,5,3,2,1
 FROM organization.directory_team_grants WHERE connection_id<>'plan-sparse' OR group_id='plan-group-00002'`, nil},
		{`ANALYZE organization.organizations; ANALYZE organization.provider_role_sources; ANALYZE organization.directory_team_grants; ANALYZE organization.directory_team_role_grants; SET statement_timeout='2s'; SET lock_timeout='1s'`, nil},
	} {
		if _, err := conn.Exec(f.ctx, seed.statement, seed.args...); err != nil {
			t.Fatal("seed native role-only page distribution", err)
		}
	}
	var deep, tail organizationpg.DirectoryTeamRoleInventoryCursor
	for index := 1; index <= 31; index++ {
		page, err := reader.ObserveDirectoryTeamRoleInventoryPage(f.ctx, s, tail, 128)
		if err != nil || len(page.Entries) != 128 || !page.More {
			t.Fatal("prepare actual role-only keyset continuations", err)
		}
		tail = page.Next
		if index == 30 {
			deep = tail
		}
	}
	const query = organizationpg.DirectoryTeamRoleInventoryPagePlanSQL
	binding, err := conn.Conn().Prepare(f.ctx, "", query)
	if err != nil {
		t.Fatal("describe real role-only page statement", err)
	}
	var columns, indexes string
	if err := conn.QueryRow(f.ctx, `SELECT
 (SELECT string_agg(table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='organization' AND table_name IN ('provider_role_sources','directory_team_grants','directory_team_role_grants')),
 (SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization'
 AND tablename IN ('organizations','provider_role_sources','directory_team_grants','directory_team_role_grants'))`).Scan(&columns, &indexes); err != nil {
		t.Fatal("describe actual role-only key types and indexes", err)
	}
	t.Logf("PostgreSQL %s; warm, serial, synthetic native role-only schema: 1000 neighbor organizations/providers, 4096 parents per dense partition,3 sparse,8193 role rows; ordinary member table absent; no concurrent writers or production-load prediction; query=%s; binding OIDs=%v; columns=%s; indexes=%s",
		conn.Conn().PgConn().ParameterStatus("server_version"), query, binding.ParamOIDs, columns, indexes)
	for _, tc := range []struct {
		name, connection, after string
		cursor                  organizationpg.DirectoryTeamRoleInventoryCursor
		generation              uint64
		parents, probes, rows   int
		more, denied            bool
	}{
		{name: "dense prefix", connection: string(s.ConnectionID), generation: s.SourceGeneration, parents: 129, probes: 128, rows: 128, more: true},
		{name: "deep dense keyset", connection: string(s.ConnectionID), generation: s.SourceGeneration, after: "plan-group-03840", cursor: deep, parents: 129, probes: 128, rows: 128, more: true},
		{name: "exact maximum tail", connection: string(s.ConnectionID), generation: s.SourceGeneration, after: "plan-group-03968", cursor: tail, parents: 128, probes: 128, rows: 128},
		{name: "sparse optional roles", connection: "plan-sparse", generation: s.SourceGeneration, parents: 3, probes: 3, rows: 3},
		{name: "empty", connection: "plan-empty", generation: s.SourceGeneration},
		{name: "stale source dense history", connection: string(s.ConnectionID), generation: s.SourceGeneration + 1, denied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			team, user := "", ""
			if tc.after != "" {
				team, user = "engineering", "member"
			}
			args := []any{keys[0], keys[1], keys[2], tc.connection, strconv.FormatUint(tc.generation, 10), strconv.FormatUint(s.MappingVersion, 10), 128, tc.after, team, user}
			var encoded pgx.ExtendedQueryBuilder
			if err := encoded.Build(conn.Conn().TypeMap(), binding, args); err != nil {
				t.Fatal("encode actual Go role-only bindings", err)
			}
			result := conn.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, encoded.ParamValues, binding.ParamOIDs, encoded.ParamFormats, nil)
			wire, err := pgx.CollectExactlyOneRow(pgx.RowsFromResultReader(conn.Conn().TypeMap(), result), pgx.RowTo[[]byte])
			if err != nil {
				t.Fatal("measure actual native role-only page", err)
			}
			var plans []struct {
				Plan        directoryMembershipPlan
				ExecutionMS float64 `json:"Execution Time"`
			}
			var access []struct {
				Plan directoryTeamRoleAttributionIndexPlan
			}
			if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
				t.Fatal("decode native role-only page measurements", err)
			}
			if err := json.Unmarshal(wire, &access); err != nil || len(access) != 1 {
				t.Fatal("decode native role-only page access conditions", err)
			}
			plan := plans[0].Plan
			if plan.examined() > float64(tc.parents+tc.probes+4) || plan.Reads+plan.Hits > 1024 || activeDirectoryInventoryScan(plan, "Seq Scan") {
				t.Fatalf("role-only page exceeded bounded parent/role access: %s", wire)
			}
			parentKeys := []string{"tenant_id", "organization_id", "provider_id", "connection_id"}
			childKeys := append(append([]string(nil), parentKeys...), "group_id", "team_id", "user_id")
			if !access[0].Plan.exactIndex("provider_role_sources_pkey", parentKeys[:3]) ||
				(!tc.denied && !access[0].Plan.exactIndex("directory_team_grants_pkey", childKeys)) ||
				(tc.probes > 0 && !access[0].Plan.exactIndex("directory_team_role_grants_pkey", childKeys)) ||
				directoryInventoryIndexLoops(plan, "directory_team_role_grants_pkey") != float64(tc.probes) {
				t.Fatalf("role-only page lost its native full-key access boundary: %s", wire)
			}
			selected := s
			selected.ConnectionID, selected.SourceGeneration = organization.ID(tc.connection), tc.generation
			var elapsed [3]time.Duration
			for sample := range elapsed {
				start := time.Now()
				got, err := reader.ObserveDirectoryTeamRoleInventoryPage(f.ctx, selected, tc.cursor, 128)
				elapsed[sample] = time.Since(start)
				if (tc.denied && !errors.Is(err, organization.ErrForbidden)) || (!tc.denied && err != nil) || len(got.Entries) != tc.rows || got.More != tc.more {
					t.Fatal("owning API returned the wrong role page", err, len(got.Entries), got.More)
				}
			}
			t.Logf("bindings=%v formats=%v; returned=%d examined=%.0f role probes=%d buffers=%d server=%.3fms API=%v plan=%s", args, encoded.ParamFormats, tc.rows, plan.examined(), tc.probes, plan.Reads+plan.Hits, plans[0].ExecutionMS, elapsed, wire)
		})
	}
	assertDirectoryTeamRoleOnlyStorage(t, f)
}
