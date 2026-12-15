//go:build integration

package postgres_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type activeTeamSelectionAccessPlan struct {
	Relation  string                          `json:"Relation Name"`
	Condition string                          `json:"Index Cond"`
	Loops     float64                         `json:"Actual Loops"`
	Plans     []activeTeamSelectionAccessPlan `json:"Plans"`
}

func (p activeTeamSelectionAccessPlan) exactCurrentScopeProbes() bool {
	if p.Loops > 0 {
		var keys []string
		switch p.Relation {
		case "organizations":
			keys = []string{"tenant_id", "organization_id"}
		case "teams":
			keys = []string{"tenant_id", "organization_id", "team_id"}
		case "team_memberships":
			keys = []string{"tenant_id", "organization_id", "team_id", "user_id"}
		}
		for _, key := range keys {
			if !strings.Contains(p.Condition, key) {
				return false
			}
		}
	}
	for _, child := range p.Plans {
		if !child.exactCurrentScopeProbes() {
			return false
		}
	}
	return true
}

// Measure warm serial queries on the actual native schema. The synthetic
// actor/tenant skew is not a production contention or cold-cache prediction.
func TestActiveTeamSelectionNativeQueryPlans(t *testing.T) {
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303})
	for _, query := range []string{
		`INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
SELECT tenant,'selection-plan-'||n,'selection-plan-'||n,'Selection plan','active',31,2,1
FROM (VALUES('org-test-basic',1000),('org-test-scope',1000),('org-test-target',20000)) distribution(tenant,total)
CROSS JOIN LATERAL generate_series(1,distribution.total) n`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
SELECT tenant_id,organization_id,'owner','owner','active',7,11 FROM organization.organizations`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
SELECT tenant_id,organization_id,'member','member','active',7,11 FROM organization.organizations
WHERE organization_id='selection-plan-1' OR tenant_id='org-test-scope'`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version)
SELECT tenant_id,organization_id,'selection-team-'||n,'Selection team',13 FROM organization.organizations CROSS JOIN generate_series(1,10) n`,
		`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version)
SELECT tenant_id,organization_id,team_id,'owner','active',17,7 FROM organization.teams`,
		`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version)
SELECT tenant_id,organization_id,team_id,'member','active',17,7 FROM organization.teams
WHERE team_id='selection-team-1' AND (organization_id='selection-plan-1' OR tenant_id='org-test-scope')`,
		`ANALYZE organization.organizations,organization.memberships,organization.teams,organization.team_memberships`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, query); err != nil {
			t.Fatal("seed representative native team selection skew", err)
		}
	}
	r := activeTeamSelectionRepository(t, f)
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	var engine, columns, indexes string
	var memberships, teams, bindings int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
(SELECT string_agg(table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='organization' AND table_name IN('organizations','memberships','teams','team_memberships')),
(SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='organization' AND tablename IN('organizations','memberships','teams','team_memberships')),
(SELECT count(*) FROM organization.memberships),(SELECT count(*) FROM organization.teams),(SELECT count(*) FROM organization.team_memberships)`).Scan(&engine, &columns, &indexes, &memberships, &teams, &bindings); err != nil {
		t.Fatal("describe actual selection schema", err)
	}
	if memberships != 23002 || teams != 220000 || bindings != 221002 {
		t.Fatal("unexpected representative distribution", memberships, teams, bindings)
	}
	t.Logf("%s; 3 tenants with 1000/1000/20000 organizations, 10 teams each; sparse actor has one organization, dense actor has 1000; memberships=%d teams=%d bindings=%d; warm serial, no concurrent load; columns=%s; indexes=%s", engine, memberships, teams, bindings, columns, indexes)
	queries := organizationpg.ActiveTeamSelectionPlanSQL()
	for _, tc := range []struct {
		name, tenant, user, org, team string
		denied                        bool
	}{
		{"sparse-unscoped-match", "org-test-basic", "member", "", "selection-team-1", false},
		{"sparse-unscoped-absent", "org-test-basic", "member", "", "missing", true},
		{"empty-actor-memberships", "org-test-basic", "second", "", "selection-team-1", true},
		{"large-unrelated-tenant-no-memberships", "org-test-target", "second", "", "selection-team-1", true},
		{"large-unrelated-tenant-no-memberships-missing-team", "org-test-target", "second", "", "missing", true},
		{"dense-unscoped-ambiguous", "org-test-scope", "member", "", "selection-team-1", true},
		{"dense-unscoped-no-match", "org-test-scope", "member", "", "missing", true},
		{"dense-scoped-match", "org-test-scope", "member", "selection-plan-500", "selection-team-1", false},
		{"authoritative-scoped-no-fallback", "org-test-basic", "member", "selection-plan-500", "selection-team-1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := queries["unscoped"]
			args := []any{tc.tenant, tc.user, tc.team}
			if tc.org != "" {
				query = queries["scoped"]
				args = append(args, tc.org)
			}
			description, err := connection.Conn().Prepare(f.ctx, "selection_"+tc.name, query)
			if err != nil {
				t.Fatal("describe native selection bindings", err)
			}
			var wire []byte
			if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var report []struct {
				Plan directoryMembershipPlan
				MS   float64 `json:"Execution Time"`
			}
			if err := json.Unmarshal(wire, &report); err != nil || len(report) != 1 {
				t.Fatal("decode native selection plan", err)
			}
			var scopeAccess []struct{ Plan activeTeamSelectionAccessPlan }
			var indexAccess []struct {
				Plan directoryTeamRoleAttributionIndexPlan
			}
			if err := json.Unmarshal(wire, &scopeAccess); err != nil || len(scopeAccess) != 1 {
				t.Fatal("decode current-scope probe conditions", err)
			}
			if err := json.Unmarshal(wire, &indexAccess); err != nil || len(indexAccess) != 1 {
				t.Fatal("decode actor-membership access", err)
			}
			if !scopeAccess[0].Plan.exactCurrentScopeProbes() ||
				tc.org == "" && !indexAccess[0].Plan.exactIndex("organization_member_user", []string{"tenant_id", "user_id"}) {
				t.Fatalf("selection lost actor-first exact scoped probes: %s", wire)
			}
			// An unscoped absence must examine the actor's current memberships,
			// not every unrelated team in the tenant. Dense cases deliberately
			// retain their 1000-org cost rather than mistaking LIMIT for a bound.
			maximumExamined := float64(128)
			if tc.org == "" && tc.tenant == "org-test-scope" {
				maximumExamined = 5000
			}
			p := report[0].Plan
			if p.examined() > maximumExamined {
				t.Fatalf("selection traversed unrelated team history: %s", wire)
			}
			if tc.org == "" {
				var baselineMS []float64
				var baselineWire []byte
				for range 3 {
					if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+queries["unscoped-before"], args...).Scan(&baselineWire); err != nil {
						t.Fatal("measure equivalent predecessor query", err)
					}
					var baseline []struct {
						Plan directoryMembershipPlan
						MS   float64 `json:"Execution Time"`
					}
					if err := json.Unmarshal(baselineWire, &baseline); err != nil || len(baseline) != 1 {
						t.Fatal("decode equivalent predecessor measurement", err)
					}
					if baseline[0].Plan.Rows != p.Rows {
						t.Fatal("actor-bounded query changed the eligible row count", baseline[0].Plan.Rows, p.Rows)
					}
					baselineMS = append(baselineMS, baseline[0].MS)
				}
				slices.Sort(baselineMS)
				t.Logf("equivalent predecessor SQL=%s; bindings=%v; three warm serial server samples p50=%.3fms max=%.3fms; last plan=%s", queries["unscoped-before"], args, baselineMS[1], baselineMS[2], baselineWire)
			}
			var samples []time.Duration
			for range 7 {
				start := time.Now()
				got, err := r.ReadActiveTeamSelection(f.ctx, identity.TenantID(tc.tenant), identity.UserID(tc.user), organization.ID(tc.org), organization.ID(tc.team))
				samples = append(samples, time.Since(start))
				if tc.denied {
					if !errors.Is(err, organization.ErrForbidden) || got != (organizationpg.ActiveTeamSelection{}) {
						t.Fatal("ineligible target disclosed a selection", got, err)
					}
				} else if err != nil || got.Team.Version != 13 || got.TeamMember.Version != 17 {
					t.Fatal("current native selection changed beside dense history", got, err)
				}
			}
			slices.Sort(samples)
			t.Logf("SQL=%s; Go binding types=all string; native parameter OIDs=%v; bindings=%v; rows=%.0f examined=%.0f shared-buffers=%d server=%.3fms; owning API seven warm serial samples p50=%s max=%s; plan=%s", query, description.ParamOIDs, args, p.Rows, p.examined(), p.Hits+p.Reads, report[0].MS, samples[3], samples[6], wire)
		})
	}
}
