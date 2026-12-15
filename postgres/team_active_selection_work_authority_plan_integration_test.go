//go:build integration

package postgres_test

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Diagnostic row locks run only in this isolated transaction. Parameters model
// Work's fixed string TextOID/binary encoding, not an ORM or interpolated SQL.
func TestActiveTeamSelectionWorkNativeQueryPlans(t *testing.T) {
	f, expected := activeTeamSelectionWorkFixture(t)
	for _, query := range []string{
		`INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
SELECT tenant,'work-plan-'||n,'work-plan-'||n,'Work plan','active',1,1,1
FROM unnest(ARRAY['org-test-basic','org-test-scope','org-test-target']) tenant CROSS JOIN generate_series(1,1000) n`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
SELECT tenant_id,organization_id,'owner','owner','active',1,1 FROM organization.organizations WHERE organization_id LIKE 'work-plan-%'`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version)
SELECT tenant_id,organization_id,'work-team-'||n,'Work team',1 FROM organization.organizations CROSS JOIN generate_series(1,10) n WHERE organization_id LIKE 'work-plan-%'`,
		`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version)
SELECT tenant_id,organization_id,team_id,'owner','active',1,1 FROM organization.teams WHERE organization_id LIKE 'work-plan-%'`,
		`ANALYZE organization.organizations,organization.memberships,organization.teams,organization.team_memberships`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, query); err != nil {
			t.Fatal("seed native exact-Work neighbors", err)
		}
	}
	var engine, indexes, columns string
	var organizations, memberships, teams, bindings int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
(SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename IN('organizations','memberships','teams','team_memberships')),
(SELECT string_agg(table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_name,ordinal_position) FROM information_schema.columns WHERE table_schema='organization' AND table_name IN('organizations','memberships','teams','team_memberships')),
(SELECT count(*) FROM organization.organizations),(SELECT count(*) FROM organization.memberships),(SELECT count(*) FROM organization.teams),(SELECT count(*) FROM organization.team_memberships)`).Scan(&engine, &indexes, &columns, &organizations, &memberships, &teams, &bindings); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s; 3 tenants/1000 neighbor organizations/10 teams each; organizations=%d memberships=%d teams=%d bindings=%d; warm serial, no concurrent load; indexes=%s; columns=%s", engine, organizations, memberships, teams, bindings, indexes, columns)
	queries := organizationpg.ActiveTeamSelectionWorkPlanSQL()
	for _, tc := range []struct {
		name, primary, alternative string
		keys                       []string
		args                       []string
	}{
		{"organization", "organizations_pkey", "", []string{"tenant_id", "organization_id"}, []string{"org-test-basic", string(expected.Organization.ID)}},
		{"member", "memberships_pkey", "organization_member_page", []string{"tenant_id", "organization_id", "user_id"}, []string{"org-test-basic", string(expected.Organization.ID), "member"}},
		{"team", "teams_pkey", "", []string{"tenant_id", "organization_id", "team_id"}, []string{"org-test-basic", string(expected.Organization.ID), "engineering"}},
		{"team-member", "team_memberships_pkey", "organization_team_mine", []string{"tenant_id", "organization_id", "team_id", "user_id"}, []string{"org-test-basic", string(expected.Organization.ID), "engineering", "member"}},
	} {
		for _, absent := range []bool{false, true} {
			name := tc.name + "-current"
			args := append([]string(nil), tc.args...)
			wantRows := float64(1)
			if absent {
				name, args[len(args)-1], wantRows = tc.name+"-absent", "missing", 0
			}
			t.Run(name, func(t *testing.T) {
				tx, err := f.pool.Raw().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback(f.ctx)
				values := make([][]byte, len(args))
				oids := make([]uint32, len(args))
				formats := make([]int16, len(args))
				for i, arg := range args {
					values[i], oids[i], formats[i] = []byte(arg), pgtype.TextOID, pgtype.BinaryFormatCode
				}
				var samples []float64
				for range 3 {
					reader := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+queries[tc.name], values, oids, formats, nil)
					rows := pgx.RowsFromResultReader(pgtype.NewMap(), reader)
					wire, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[[]byte])
					if err != nil {
						t.Fatal("measure Work-native parameter encoding", err)
					}
					var report []struct {
						Plan directoryMembershipPlan
						MS   float64 `json:"Execution Time"`
					}
					var access []struct {
						Plan directoryTeamRoleAttributionIndexPlan
					}
					if err := json.Unmarshal(wire, &report); err != nil || len(report) != 1 {
						t.Fatal(err)
					}
					if err := json.Unmarshal(wire, &access); err != nil || len(access) != 1 {
						t.Fatal(err)
					}
					p := report[0].Plan
					if p.Rows != wantRows || p.examined() > 2 || p.Hits+p.Reads > 32 ||
						!access[0].Plan.exactIndex(tc.primary, tc.keys) && (tc.alternative == "" || !access[0].Plan.exactIndex(tc.alternative, tc.keys)) {
						t.Fatalf("exact Work lock traversed unrelated membership history: %s", wire)
					}
					samples = append(samples, report[0].MS)
					t.Logf("SQL=%s; actual Go arguments=string, modeled Work OIDs=%v binary formats=%v; bindings=%v; rows=%.0f examined=%.0f buffers=%d server=%.3fms plan=%s", queries[tc.name], oids, formats, args, p.Rows, p.examined(), p.Hits+p.Reads, report[0].MS, wire)
				}
				slices.Sort(samples)
				t.Logf("three warm serial lock samples p50=%.3fms max=%.3fms", samples[1], samples[2])
			})
		}
	}
	var durations []time.Duration
	for range 3 {
		coordinator, owner, command, plan := prepareActiveTeamSelectionWork(t, f, expected)
		started := time.Now()
		result, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
		durations = append(durations, time.Since(started))
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || owner.applied != 1 || owner.checked != 1 {
			t.Fatal("owning genuine Work lost the same exact membership beside dense history", err, result.Outcome)
		}
	}
	slices.Sort(durations)
	t.Logf("incremental fence is four exact row locks plus existing scoped authority per callback; both callbacks run. Complete owning synthetic coordinator/audit/outbox command three warm serial samples p50=%s max=%s; not session-effect or production latency proof", durations[1], durations[2])
}
