//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
)

func TestDirectoryTeamMemberInventoryPagesTraverseBeyondWholeObservationBound(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	installDirectoryTeamMemberMigration(t, f)
	for _, statement := range []string{
		`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT $1,$2,$3,partition.connection,'page-group-'||lpad(n::text,3,'0'),'engineering','member',7,2,n%2=0
 FROM (VALUES($4::text),('neighbor')) partition(connection) CROSS JOIN generate_series(1,259) n`,
		`INSERT INTO organization.directory_team_role_grants
 (tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,'retained-resource','historical-role',3,5,2,3,4
 FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
		`INSERT INTO organization.directory_team_member_sources
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,member_resource_id,grant_version,organization_member_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,'last-member-resource',7,2,11,13,17
 FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID)); err != nil {
			t.Fatal("seed retained parent/member/role epochs", err)
		}
	}
	before := directoryTeamMemberSnapshot(t, f)
	authorityBefore := directoryTeamRoleAttributionSnapshot(t, f)
	readSourceAuthority := func() string {
		t.Helper()
		var snapshot string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'sources',(SELECT jsonb_agg(to_jsonb(s) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources s),
 'authority',(SELECT jsonb_agg(to_jsonb(a) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities a))::text`).Scan(&snapshot); err != nil {
			t.Fatal("snapshot source/permission authority", err)
		}
		return snapshot
	}
	sourceAuthorityBefore := readSourceAuthority()
	whole, err := repo.ObserveDirectoryTeamMemberInventory(f.ctx, s, 128)
	if err != nil || whole.Complete || whole.Entries != nil {
		t.Fatal("incumbent whole observation exposed an overflow prefix", err)
	}
	for _, limit := range []uint16{1, 128} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			var cursor organizationpg.DirectoryTeamMemberInventoryCursor
			count := 0
			for {
				page, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, cursor, limit)
				if err != nil || len(page.Entries) == 0 || len(page.Entries) > int(limit) {
					t.Fatal("bounded continuation failed", err, len(page.Entries))
				}
				for _, entry := range page.Entries {
					count++
					parent := entry.Parent
					if parent.Scope.GroupID != organization.ID(fmt.Sprintf("page-group-%03d", count)) || parent.Scope.ConnectionID != s.ConnectionID || parent.Version != 7 || parent.MemberVersion != 2 || parent.Active != (count%2 == 0) || parent.RetainedGrantVersion != 3 || parent.RetainedBindingVersion != 5 || parent.Retained.MemberResourceID != "retained-resource" || parent.Retained.RoleID != "historical-role" || parent.Retained.ProviderVersion != 2 || parent.Retained.MappingVersion != 3 || parent.Retained.ConnectionVersion != 4 || entry.Source.MemberResourceID != "last-member-resource" || entry.Source.Scope != parent.Scope || entry.Source.ProviderVersion != 11 || entry.Source.MappingVersion != 13 || entry.Source.ConnectionVersion != 17 {
						t.Fatal("page omitted, duplicated, reordered or reinterpreted retained attribution", count)
					}
				}
				if !page.More {
					if page.Next != (organizationpg.DirectoryTeamMemberInventoryCursor{}) || count != 259 {
						t.Fatal("wrong statement-local tail", count)
					}
					break
				}
				if page.Next == cursor || len(page.Entries) != int(limit) || count >= 259 {
					t.Fatal("non-advancing continuation")
				}
				cursor = page.Next
			}
		})
	}
	if directoryTeamMemberSnapshot(t, f) != before || directoryTeamRoleAttributionSnapshot(t, f) != authorityBefore || readSourceAuthority() != sourceAuthorityBefore {
		t.Fatal("paged observations wrote retained state")
	}
}

func TestDirectoryTeamMemberInventoryPagesExactKeysAndStatementLocalAuthority(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	installDirectoryTeamMemberMigration(t, f)
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "analytics", 3))
	f.add(t, "org-test-basic", "second", organization.RoleMember, 4)
	keys := []organizationpg.DirectoryTeamGrantScope{
		{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: "group", TeamID: "analytics", UserID: "member"},
		{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: "group", TeamID: "analytics", UserID: "second"},
		{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID, ConnectionID: s.ConnectionID, GroupID: "group", TeamID: "engineering", UserID: "member"},
	}
	for _, key := range keys {
		seedDirectoryTeamAttributionMembership(t, f, key)
	}
	var cursor organizationpg.DirectoryTeamMemberInventoryCursor
	var firstContinuation organizationpg.DirectoryTeamMemberInventoryCursor
	for index, key := range keys {
		page, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, cursor, 1)
		if err != nil || len(page.Entries) != 1 || page.Entries[0].Parent.Scope != key || page.Entries[0].Source != (organizationpg.DirectoryTeamMemberSource{}) || page.More != (index < len(keys)-1) {
			t.Fatal("compound parent key boundary changed", err, index)
		}
		if index == 0 {
			firstContinuation = page.Next
			for _, change := range []func(*organizationpg.DirectoryTeamInventoryScope){
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.TenantID = "foreign" },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.OrganizationID = "foreign" },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.ProviderID = "foreign" },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.ConnectionID = "foreign" },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.SourceGeneration++ },
				func(s *organizationpg.DirectoryTeamInventoryScope) { s.MappingVersion++ },
			} {
				other := s
				change(&other)
				got, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, other, page.Next, 1)
				if !errors.Is(err, organization.ErrInvalidInput) || !reflect.DeepEqual(got, organizationpg.DirectoryTeamMemberInventoryPage{}) {
					t.Fatal("cursor reused against another exact source", err)
				}
			}
			// A deleted prior key is still a usable position, not a persisted checkpoint.
			if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM organization.directory_team_grants WHERE group_id='group' AND team_id='analytics' AND user_id='member'`); err != nil {
				t.Fatal(err)
			}
		}
		cursor = page.Next
	}
	for _, limit := range []uint16{0, 129} {
		got, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, organizationpg.DirectoryTeamMemberInventoryCursor{}, limit)
		if !errors.Is(err, organization.ErrInvalidInput) || !reflect.DeepEqual(got, organizationpg.DirectoryTeamMemberInventoryPage{}) {
			t.Fatal("invalid page limit disclosed attribution", err)
		}
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if got, err := repo.ObserveDirectoryTeamMemberInventoryPage(ctx, s, organizationpg.DirectoryTeamMemberInventoryCursor{}, 1); !errors.Is(err, context.Canceled) || !reflect.DeepEqual(got, organizationpg.DirectoryTeamMemberInventoryPage{}) {
		t.Fatal("cancelled observation disclosed attribution", err)
	}
	for _, mutation := range []string{
		`UPDATE organization.provider_role_sources SET generation=generation+1`,
		`UPDATE organization.provider_role_sources SET generation=generation-1,mapping_version=mapping_version+1`,
		`UPDATE organization.provider_role_sources SET mapping_version=mapping_version-1,active=false`,
		`UPDATE organization.provider_role_sources SET active=true; UPDATE organization.organizations SET state='archived'`,
		`UPDATE organization.organizations SET state='active'; UPDATE organization.provider_role_sources SET active=false,deletion_cascade_id=decode(repeat('01',16),'hex')`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, mutation); err != nil {
			t.Fatal(err)
		}
		got, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, organizationpg.DirectoryTeamMemberInventoryCursor{}, 1)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(got, organizationpg.DirectoryTeamMemberInventoryPage{}) {
			t.Fatal("current source/organization authority not rechecked", err)
		}
		continued, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, firstContinuation, 1)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(continued, organizationpg.DirectoryTeamMemberInventoryPage{}) {
			t.Fatal("continuation retained stale source authority", err)
		}
	}
}

func TestDirectoryTeamMemberInventoryPagesEmptyExactTailAndMemberEpochs(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	installDirectoryTeamMemberMigration(t, f)
	zero := organizationpg.DirectoryTeamMemberInventoryPage{}
	if got, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, organizationpg.DirectoryTeamMemberInventoryCursor{}, 128); err != nil || !reflect.DeepEqual(got, zero) {
		t.Fatal("admitted empty scope", err)
	}
	for _, statement := range []string{
		`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT $1,$2,$3,$4,'exact-'||lpad(n::text,3,'0'),'engineering','member',7,2,false FROM generate_series(1,128) n`,
		`INSERT INTO organization.directory_team_member_sources
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,member_resource_id,grant_version,organization_member_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,'member-resource',
 CASE WHEN group_id='exact-001' THEN 6 ELSE 7 END,
 CASE WHEN group_id='exact-002' THEN 1 ELSE 2 END,3,5,7
 FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID)); err != nil {
			t.Fatal("seed exact and invalidated member provenance", err)
		}
	}
	got, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, organizationpg.DirectoryTeamMemberInventoryCursor{}, 128)
	if err != nil || len(got.Entries) != 128 || got.More || got.Next != (organizationpg.DirectoryTeamMemberInventoryCursor{}) {
		t.Fatal("exact maximum tail claimed an additional page", err)
	}
	for index, entry := range got.Entries {
		if entry.Parent.Version != 7 || entry.Parent.MemberVersion != 2 || entry.Parent.Active || (index < 2 && entry.Source != (organizationpg.DirectoryTeamMemberSource{})) || (index >= 2 && entry.Source.MemberResourceID != "member-resource") {
			t.Fatal("member evidence did not match both retained epochs", index)
		}
	}
	for _, change := range []func(*organizationpg.DirectoryTeamInventoryScope){
		func(s *organizationpg.DirectoryTeamInventoryScope) { s.TenantID = "org-test-scope" },
		func(s *organizationpg.DirectoryTeamInventoryScope) { s.OrganizationID = "missing" },
		func(s *organizationpg.DirectoryTeamInventoryScope) { s.ProviderID = "missing" },
	} {
		other := s
		change(&other)
		if got, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, other, organizationpg.DirectoryTeamMemberInventoryCursor{}, 128); !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(got, zero) {
			t.Fatal("foreign scope disclosed retained parents", err)
		}
	}
	otherConnection := s
	otherConnection.ConnectionID = "missing"
	if got, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, otherConnection, organizationpg.DirectoryTeamMemberInventoryCursor{}, 128); err != nil || !reflect.DeepEqual(got, zero) {
		t.Fatal("connection was treated as live authority rather than exact scope", err)
	}
}

func TestDirectoryTeamMemberInventoryPageNativeQueryPlans(t *testing.T) {
	f, repo, s := directoryTeamInventoryFixture(t)
	installDirectoryTeamMemberMigration(t, f)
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
 SELECT $1,'page-plan-org-'||n,'page-plan-org-'||n,'Inventory neighbor','active',1,1,1 FROM generate_series(1,1000) n`, keys[:1]},
		{`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
 SELECT $1,$2,'page-plan-provider-'||n,11,13,true FROM generate_series(1,1000) n`, keys[:2]},
		{`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
 SELECT $1,$2,$3,partition.connection,'plan-group-'||lpad(n::text,5,'0'),'engineering','member',7,1,n%9=0
 FROM (VALUES($4::text,4096),('plan-neighbor',4096),('plan-sparse',3)) partition(connection,total)
 CROSS JOIN LATERAL generate_series(1,partition.total) n`, keys},
		{`INSERT INTO organization.directory_team_role_grants
 (tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,'retained-member','historical-role',3,5,3,2,1
 FROM organization.directory_team_grants WHERE connection_id<>'plan-sparse' OR group_id='plan-group-00002'`, nil},
		{`INSERT INTO organization.directory_team_member_sources
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,member_resource_id,grant_version,organization_member_version,provider_version,mapping_version,connection_version)
 SELECT tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,'last-member',7,1,11,13,17
 FROM organization.directory_team_grants WHERE connection_id<>'plan-sparse' OR group_id='plan-group-00003'`, nil},
		{`ANALYZE organization.organizations; ANALYZE organization.provider_role_sources; ANALYZE organization.directory_team_grants; ANALYZE organization.directory_team_role_grants; ANALYZE organization.directory_team_member_sources; SET statement_timeout='2s'; SET lock_timeout='1s'`, nil},
	} {
		if _, err := conn.Exec(f.ctx, seed.statement, seed.args...); err != nil {
			t.Fatal("seed native paged-attribution distribution", err)
		}
	}
	var deep, tail organizationpg.DirectoryTeamMemberInventoryCursor
	for index := 1; index <= 31; index++ {
		page, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, s, tail, 128)
		if err != nil || len(page.Entries) != 128 || !page.More {
			t.Fatal("prepare real public keyset continuations", err)
		}
		tail = page.Next
		if index == 30 {
			deep = tail
		}
	}
	const query = organizationpg.DirectoryTeamMemberInventoryPagePlanSQL
	binding, err := conn.Conn().Prepare(f.ctx, "", query)
	if err != nil {
		t.Fatal("describe real paged inventory statement", err)
	}
	var columns, indexes string
	if err := conn.QueryRow(f.ctx, `SELECT
 (SELECT string_agg(table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='organization' AND table_name IN ('provider_role_sources','directory_team_grants','directory_team_role_grants','directory_team_member_sources')),
 (SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization'
 AND tablename IN ('organizations','provider_role_sources','directory_team_grants','directory_team_role_grants','directory_team_member_sources'))`).Scan(&columns, &indexes); err != nil {
		t.Fatal("describe native key types/indexes", err)
	}
	t.Logf("PostgreSQL %s; warm, serial, synthetic native schema: 1000 neighbor organizations/providers, 4096 parents in each dense partition, 3 in sparse, 8193 role/member rows each; no concurrent writers or production-load prediction; query=%s; binding OIDs=%v; columns=%s; indexes=%s",
		conn.Conn().PgConn().ParameterStatus("server_version"), query, binding.ParamOIDs, columns, indexes)
	for _, tc := range []struct {
		name, connection, after string
		cursor                  organizationpg.DirectoryTeamMemberInventoryCursor
		generation              uint64
		parents, probes, rows   int
		more, denied            bool
	}{
		{name: "dense prefix", connection: string(s.ConnectionID), generation: s.SourceGeneration, parents: 129, probes: 128, rows: 128, more: true},
		{name: "deep dense keyset", connection: string(s.ConnectionID), generation: s.SourceGeneration, after: "plan-group-03840", cursor: deep, parents: 129, probes: 128, rows: 128, more: true},
		{name: "exact maximum tail", connection: string(s.ConnectionID), generation: s.SourceGeneration, after: "plan-group-03968", cursor: tail, parents: 128, probes: 128, rows: 128},
		{name: "sparse optional children", connection: "plan-sparse", generation: s.SourceGeneration, parents: 3, probes: 3, rows: 3},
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
				t.Fatal("encode actual Go bindings", err)
			}
			result := conn.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, encoded.ParamValues, binding.ParamOIDs, encoded.ParamFormats, nil)
			wire, err := pgx.CollectExactlyOneRow(pgx.RowsFromResultReader(conn.Conn().TypeMap(), result), pgx.RowTo[[]byte])
			if err != nil {
				t.Fatal("measure actual native paged query", err)
			}
			var plans []struct {
				Plan        directoryMembershipPlan
				ExecutionMS float64 `json:"Execution Time"`
			}
			var access []struct {
				Plan directoryTeamRoleAttributionIndexPlan
			}
			if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
				t.Fatal("decode native paged measurements", err)
			}
			if err := json.Unmarshal(wire, &access); err != nil || len(access) != 1 {
				t.Fatal("decode native paged access conditions", err)
			}
			plan := plans[0].Plan
			if plan.examined() > float64(tc.parents+2*tc.probes+4) || plan.Reads+plan.Hits > 2048 || activeDirectoryInventoryScan(plan, "Seq Scan") {
				t.Fatalf("page read outside its bounded path: %s", wire)
			}
			parentKeys := []string{"tenant_id", "organization_id", "provider_id", "connection_id"}
			childKeys := append(append([]string(nil), parentKeys...), "group_id", "team_id", "user_id")
			if !access[0].Plan.exactIndex("provider_role_sources_pkey", parentKeys[:3]) ||
				(!tc.denied && !access[0].Plan.exactIndex("directory_team_grants_pkey", childKeys)) ||
				(tc.probes > 0 && (!access[0].Plan.exactIndex("directory_team_role_grants_pkey", childKeys) || !access[0].Plan.exactIndex("directory_team_member_sources_pkey", childKeys))) ||
				directoryInventoryIndexLoops(plan, "directory_team_role_grants_pkey") != float64(tc.probes) || directoryInventoryIndexLoops(plan, "directory_team_member_sources_pkey") != float64(tc.probes) {
				t.Fatalf("page lost native full-key access boundary: %s", wire)
			}
			selected := s
			selected.ConnectionID, selected.SourceGeneration = organization.ID(tc.connection), tc.generation
			var elapsed [3]time.Duration
			for sample := range elapsed {
				start := time.Now()
				got, err := repo.ObserveDirectoryTeamMemberInventoryPage(f.ctx, selected, tc.cursor, 128)
				elapsed[sample] = time.Since(start)
				if (tc.denied && !errors.Is(err, organization.ErrForbidden)) || (!tc.denied && err != nil) || len(got.Entries) != tc.rows || got.More != tc.more {
					t.Fatal("owning API returned wrong observed page", err, len(got.Entries), got.More)
				}
			}
			t.Logf("bindings=%v formats=%v; returned=%d examined=%.0f role/member probes=%d each buffers=%d server=%.3fms API=%v plan=%s", args, encoded.ParamFormats, tc.rows, plan.examined(), tc.probes, plan.Reads+plan.Hits, plans[0].ExecutionMS, elapsed, wire)
		})
	}
}
