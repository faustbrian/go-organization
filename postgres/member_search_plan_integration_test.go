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

type memberSearchTrace struct {
	mu    sync.Mutex
	calls int
	sql   string
	args  []any
}

func (r *memberSearchTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if strings.Contains(q.SQL, "FROM organization.memberships WHERE") && strings.Contains(q.SQL, "ORDER BY user_id") {
		r.sql, r.args = q.SQL, slices.Clone(q.Args)
	}
	return ctx
}

func (*memberSearchTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type memberSearchPlanNode struct {
	Kind     string                 `json:"Node Type"`
	Index    string                 `json:"Index Name,omitempty"`
	Loops    float64                `json:"Actual Loops"`
	Rows     float64                `json:"Actual Rows"`
	Removed  float64                `json:"Rows Removed by Filter,omitempty"`
	Hits     int                    `json:"Shared Hit Blocks"`
	Reads    int                    `json:"Shared Read Blocks"`
	Sort     string                 `json:"Sort Method,omitempty"`
	Children []memberSearchPlanNode `json:"Plans,omitempty"`
}

func TestMemberSearchNativeQueryPlan(t *testing.T) {
	f, _ := memberSearchNativeFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'org-test-basic','history-'||lpad(n::text,6,'0'),'active',1 FROM generate_series(1,20000) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT 'org-test-basic',$1,'history-'||lpad(n::text,6,'0'),'member','active',1,1 FROM generate_series(1,20000) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET member_count=20008 WHERE tenant_id='org-test-basic'; ANALYZE organization.memberships`); err != nil {
		t.Fatal(err)
	}
	trace := new(memberSearchTrace)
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
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),count(*) FROM organization.memberships`).Scan(&server, &rows); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='organization.memberships'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename='memberships'`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PG%s controlled rows=%d; hot tenant/org20008,foreign tenant2; all active; normal planner,warm local pages,no concurrent load; columns=%s; indexes=%s", server, rows, columns, indexes)
	for index, tc := range []struct {
		name, search, after string
		limit               uint32
		rows                int
	}{
		{"legacy", "", "", 1, 1},
		{"sparse", "member-", "", 1, 1},
		{"dense", "history", "", 1, 1},
		{"maximum", "history", "", 200, 200},
		{"no-match", "absent", "", 1, 0},
		{"deep", "member-", "history-019950", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := organization.Query{Operation: organization.ListMembers, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: metadataOrganization, Search: tc.search, Cursor: identity.UserID(tc.after), Limit: tc.limit}
			var statement string
			var arguments []any
			for sample := range 3 {
				trace.mu.Lock()
				trace.calls, trace.sql, trace.args = 0, "", nil
				trace.mu.Unlock()
				started := time.Now()
				page, err := repository.Read(f.ctx, q)
				elapsed := time.Since(started)
				if err != nil || len(page.Members) != tc.rows {
					t.Fatal("measured native search changed outcome", err)
				}
				trace.mu.Lock()
				calls := trace.calls
				statement, arguments = trace.sql, slices.Clone(trace.args)
				trace.mu.Unlock()
				if statement == "" {
					t.Fatal("actual native statement was not captured")
				}
				t.Logf("sample%d returned=%d native-read=%s logical-SQL-calls=%d including current actor (1s native read budget)", sample, len(page.Members), elapsed, calls)
			}
			connection, err := f.pool.Raw().Acquire(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			description, err := connection.Conn().Prepare(f.ctx, fmt.Sprintf("member_search_%d", index), statement)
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
				Plan          memberSearchPlanNode
				ExecutionTime float64 `json:"Execution Time"`
			}
			if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode native executed plan")
			}
			projection, err := json.Marshal(plans[0])
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("actual SQL=%s; Go-binding-types=%v; PostgreSQL-parameter-OIDs=%v; instrumented-plan=%s", statement, kinds, description.ParamOIDs, projection)
		})
	}
}
