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

func TestDirectoryTeamInventoryNativeQueryPlan(t *testing.T) {
	f, repo, scope := directoryTeamInventoryFixture(t)
	conn, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	keys := []any{string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ConnectionID)}
	for _, seed := range []struct {
		statement string
		args      []any
	}{
		{`INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
 SELECT $1,'team-plan-org-'||n,'team-plan-org-'||n,'Inventory neighbor','active',1,1,1 FROM generate_series(1,1000) n`, keys[:1]},
		{`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT $1,$2,'team-plan-provider-'||n,11,13,true FROM generate_series(1,1000) n`, keys[:2]},
		{`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT $1,$2,$3,partition.connection,'plan-group-'||lpad(n::text,5,'0'),'engineering','member',7,1,n%9=0
 FROM (VALUES($4::text,4000),('plan-neighbor',4000),('plan-sparse',3)) partition(connection,total)
 CROSS JOIN LATERAL generate_series(1,partition.total) n`, keys},
		{`INSERT INTO organization.directory_team_role_grants
 (tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,'retained-member','historical-role',7,5,3,2,1
 FROM organization.directory_team_grants WHERE group_id LIKE 'plan-group-%' AND (connection_id<>'plan-sparse' OR group_id='plan-group-00002')`, nil},
		{`ANALYZE organization.organizations; ANALYZE organization.provider_role_sources; ANALYZE organization.directory_team_grants; ANALYZE organization.directory_team_role_grants; SET statement_timeout='2s'; SET lock_timeout='1s'`, nil},
	} {
		if _, err := conn.Exec(f.ctx, seed.statement, seed.args...); err != nil {
			t.Fatal("seed native retained-attribution distribution", err)
		}
	}

	const query = organizationpg.DirectoryTeamInventoryPlanSQL
	binding, err := conn.Conn().Prepare(f.ctx, "", query)
	if err != nil {
		t.Fatal("describe real inventory statement", err)
	}
	t.Logf("PostgreSQL %s; warm, serial, synthetic native schema: 1000 neighbor organizations/providers, 4000 parents in each dense partition, 3 in sparse, 8001 roles; query=%s; binding OIDs=%v (string/string/string/string/string/string/int)",
		conn.Conn().PgConn().ParameterStatus("server_version"), query, binding.ParamOIDs)
	for _, tc := range []struct {
		name, connection    string
		generation          uint64
		parents, roleProbes int
		returned            int
		complete, denied    bool
	}{
		{name: "admitted sparse", connection: "plan-sparse", generation: scope.SourceGeneration, parents: 3, roleProbes: 3, returned: 3, complete: true},
		{name: "admitted empty", connection: "plan-empty", generation: scope.SourceGeneration, complete: true},
		{name: "dense overflow", connection: string(scope.ConnectionID), generation: scope.SourceGeneration, parents: 129},
		{name: "stale source with dense history", connection: string(scope.ConnectionID), generation: scope.SourceGeneration + 1, denied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const limit = 128
			args := []any{keys[0], keys[1], keys[2], tc.connection, strconv.FormatUint(tc.generation, 10), strconv.FormatUint(scope.MappingVersion, 10), limit}
			var encoded pgx.ExtendedQueryBuilder
			if err := encoded.Build(conn.Conn().TypeMap(), binding, args); err != nil {
				t.Fatal("encode actual Go bindings", err)
			}
			result := conn.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, encoded.ParamValues, binding.ParamOIDs, encoded.ParamFormats, nil)
			rows := pgx.RowsFromResultReader(conn.Conn().TypeMap(), result)
			wire, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[[]byte])
			if err != nil {
				t.Fatal("measure actual native query", err)
			}
			var plans []struct {
				Plan        directoryMembershipPlan
				ExecutionMS float64 `json:"Execution Time"`
			}
			var access []struct {
				Plan directoryTeamRoleAttributionIndexPlan
			}
			if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
				t.Fatal("decode native inventory measurements", err)
			}
			if err := json.Unmarshal(wire, &access); err != nil || len(access) != 1 {
				t.Fatal("decode native inventory access conditions", err)
			}
			plan := plans[0].Plan
			if plan.examined() > float64(tc.parents+tc.roleProbes+4) || plan.Reads+plan.Hits > 512 || activeDirectoryInventoryScan(plan, "Seq Scan") {
				t.Fatalf("inventory read outside its bounded path: %s", wire)
			}
			parentKeys := []string{"tenant_id", "organization_id", "provider_id", "connection_id"}
			roleKeys := append(append([]string(nil), parentKeys...), "user_id", "group_id", "team_id")
			if !access[0].Plan.exactIndex("provider_role_sources_pkey", parentKeys[:3]) ||
				(!tc.denied && !access[0].Plan.exactIndex("directory_team_grants_pkey", parentKeys)) ||
				(tc.roleProbes > 0 && !access[0].Plan.exactIndex("directory_team_role_grants_pkey", roleKeys)) ||
				directoryInventoryIndexLoops(plan, "directory_team_role_grants_pkey") != float64(tc.roleProbes) {
				t.Fatalf("inventory lost its exact parent/role access boundary: %s", wire)
			}
			selected := scope
			selected.ConnectionID = organization.ID(tc.connection)
			selected.SourceGeneration = tc.generation
			var elapsed [3]time.Duration
			for sample := range elapsed {
				start := time.Now()
				got, err := repo.ObserveDirectoryTeamInventory(f.ctx, selected, limit)
				elapsed[sample] = time.Since(start)
				if (tc.denied && !errors.Is(err, organization.ErrForbidden)) || (!tc.denied && err != nil) || got.Complete != tc.complete || len(got.Entries) != tc.returned {
					t.Fatal("owning API returned the wrong disposition or prefix", err, got.Complete, len(got.Entries))
				}
			}
			t.Logf("bindings=%v formats=%v; returned=%d examined=%.0f role-probes=%d buffers=%d server=%.3fms API=%v plan=%s", args, encoded.ParamFormats, tc.returned, plan.examined(), tc.roleProbes, plan.Reads+plan.Hits, plans[0].ExecutionMS, elapsed, wire)
		})
	}
}

func activeDirectoryInventoryScan(p directoryMembershipPlan, node string) bool {
	if p.Node == node && p.Loops > 0 {
		return true
	}
	for _, child := range p.Plans {
		if activeDirectoryInventoryScan(child, node) {
			return true
		}
	}
	return false
}

func directoryInventoryIndexLoops(p directoryMembershipPlan, index string) float64 {
	loops := 0.0
	if p.Index == index {
		loops = p.Loops
	}
	for _, child := range p.Plans {
		loops += directoryInventoryIndexLoops(child, index)
	}
	return loops
}
