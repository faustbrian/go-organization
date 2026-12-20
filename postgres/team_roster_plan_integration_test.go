//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type rosterQueryTrace struct {
	mu    sync.Mutex
	calls int
	sql   string
	args  []any
}

func (r *rosterQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if strings.Contains(q.SQL, "SELECT tm.user_id,tm.version::text") && strings.Contains(q.SQL, "ORDER BY tm.user_id") {
		r.sql, r.args = q.SQL, slices.Clone(q.Args)
	}
	return ctx
}
func (*rosterQueryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type rosterPlanNode struct {
	Kind     string           `json:"Node Type"`
	Index    string           `json:"Index Name,omitempty"`
	Loops    float64          `json:"Actual Loops"`
	Rows     float64          `json:"Actual Rows"`
	Removed  float64          `json:"Rows Removed by Filter,omitempty"`
	Joined   float64          `json:"Rows Removed by Join Filter,omitempty"`
	Hits     int              `json:"Shared Hit Blocks"`
	Reads    int              `json:"Shared Read Blocks"`
	Sort     string           `json:"Sort Method,omitempty"`
	Children []rosterPlanNode `json:"Plans,omitempty"`
}

func TestTeamRosterNativeMaximumBindingBudget(t *testing.T) {
	f, _, _ := rosterNativeFixture(t)
	// Retained old-admission bindings are a real eligibility partition: an
	// output limit does not bound the historical candidates examined by this join.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'org-test-basic','aaa-history-'||lpad(n::text,6,'0'),'active',1 FROM generate_series(1,20000) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT 'org-test-basic',$1,'aaa-history-'||lpad(n::text,6,'0'),'member','active',2,2 FROM generate_series(1,20000) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) SELECT 'org-test-basic',$1,'engineering','aaa-history-'||lpad(n::text,6,'0'),'active',1,1 FROM generate_series(1,20000) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET member_count=20204 WHERE tenant_id='org-test-basic'; ANALYZE organization.memberships; ANALYZE organization.team_memberships`); err != nil {
		t.Fatal(err)
	}
	trace := new(rosterQueryTrace)
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database, config.ConnConfig.Tracer = f.database, trace
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	repository, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	var server, columns, indexes string
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),count(*) FROM organization.team_memberships`).Scan(&server, &rows); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='organization.team_memberships'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename IN('team_memberships','memberships')`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PG%s controlled team bindings=%d,202 current admissions,20000 retained stale admissions; one hot tenant/org/team and one empty team; normal planner,warm local cache,no concurrent load; columns=%s; indexes=%s", server, rows, columns, indexes)
	for index, tc := range []struct {
		name, after string
		limit       uint32
		legacy      bool
		rows        int
	}{
		{"legacy100-sparse", "", 100, true, 100},
		{"selected200-sparse", "", 200, false, 200},
		{"selected200-dense", "aaa-history-020000", 200, false, 200},
		{"selected-deep", "roster-150", 200, false, 50},
		{"selected-no-match", "zzz", 200, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := organization.TeamRosterQuery{TenantID: "org-test-basic", ActorID: "owner", OrganizationID: metadataOrganization, TeamID: "engineering", After: identity.UserID(tc.after), Limit: tc.limit}
			var statement string
			var arguments []any
			for sample := range 3 {
				trace.mu.Lock()
				trace.calls, trace.sql, trace.args = 0, "", nil
				trace.mu.Unlock()
				started := time.Now()
				var page organization.View
				var err error
				if tc.legacy {
					page, err = repository.Read(f.ctx, organization.Query{Operation: organization.ListTeamMembers, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, TeamID: q.TeamID, TeamCursor: tc.after, Limit: tc.limit})
				} else {
					page, err = repository.ReadTeamRoster(f.ctx, q)
				}
				elapsed := time.Since(started)
				if err != nil || len(page.TeamMembers) != tc.rows {
					t.Fatal("measured native roster changed outcome", err)
				}
				trace.mu.Lock()
				calls := trace.calls
				statement, arguments = trace.sql, slices.Clone(trace.args)
				trace.mu.Unlock()
				if statement == "" {
					t.Fatal("actual original roster statement was not captured")
				}
				t.Logf("sample%d returned=%d native-read=%s logical-SQL-calls=%d including actual current authority/team (1s native read budget)", sample, len(page.TeamMembers), elapsed, calls)
			}
			connection, err := f.pool.Raw().Acquire(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			description, err := connection.Conn().Prepare(f.ctx, fmt.Sprintf("roster_maximum_%d", index), statement)
			connection.Release()
			if err != nil {
				t.Fatal(err)
			}
			kinds := make([]string, len(arguments))
			for n, value := range arguments {
				kinds[n] = fmt.Sprintf("%T", value)
			}
			var wire []byte
			if err := f.pool.Raw().QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement, arguments...).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var plans []struct {
				Plan          rosterPlanNode
				ExecutionTime float64 `json:"Execution Time"`
			}
			if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode native executed plan")
			}
			projection, err := json.Marshal(plans[0])
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("unchanged SQL=%s; Go-binding-types=%v; PostgreSQL-parameter-OIDs=%v; instrumented-plan=%s", statement, kinds, description.ParamOIDs, projection)
		})
	}
}
