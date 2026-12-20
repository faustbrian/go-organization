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

type myDirectoryQueryTrace struct {
	mu    sync.Mutex
	calls int
	sql   string
	args  []any
}

func (r *myDirectoryQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if strings.Contains(q.SQL, "SELECT t.team_id,t.name,t.version::text") && strings.Contains(q.SQL, "ORDER BY t.team_id") {
		r.sql, r.args = q.SQL, slices.Clone(q.Args)
	}
	return ctx
}
func (*myDirectoryQueryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestMyTeamDirectoryNativeMaximumBindingBudget(t *testing.T) {
	f, _, _ := myDirectoryNativeFixture(t)
	// This selected fixture reaches the actual10000-team catalog/config ceiling.
	// Only202 teams belong to the actor;9798 preceding teams belong to another
	// current member. This measures the affected own-binding predicate, not a
	// population-scale campaign or a query-optimization proposal.
	for _, statement := range []string{
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) SELECT 'org-test-basic',$1,'aaa-other-'||lpad(n::text,4,'0'),'Other user',1 FROM generate_series(2000,9797) n`,
		`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) SELECT 'org-test-basic',$1,'aaa-other-'||lpad(n::text,4,'0'),'second','active',1,1 FROM generate_series(2000,9797) n`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, string(metadataOrganization)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE organization.teams,organization.team_memberships,organization.memberships`); err != nil {
		t.Fatal(err)
	}
	trace := new(myDirectoryQueryTrace)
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
	var server, indexes, columns string
	var count int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),count(*) FROM organization.teams WHERE tenant_id='org-test-basic'`).Scan(&server, &count); err != nil {
		t.Fatal(err)
	}
	if count != 10000 {
		t.Fatal("maximum fixture did not contain10000 actual hot-scope teams", count)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='organization.teams'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename IN('teams','team_memberships','memberships')`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PG%s actual10000-team hot scope at catalog/configured ceiling,202 own +9798 other-user bindings,one separate tenant own team; current ordinary member; analyzed fixture,normal planner,warm local cache,no concurrent load; columns=%s; indexes=%s", server, columns, indexes)
	var originalSQL string
	for index, tc := range []struct {
		name, tenant, after string
		limit               uint32
		legacy              bool
		rows                int
	}{
		{"legacy100", "org-test-basic", "", 100, true, 100},
		{"selected200", "org-test-basic", "", 200, false, 200},
		{"selected200-dense", "org-test-basic", "aaa-other-9797", 200, false, 200},
		{"selected-deep", "org-test-basic", "mine-150", 200, false, 50},
		{"selected-no-match", "org-test-basic", "zz", 200, false, 0},
		{"selected-other-tenant", "org-test-scope", "", 200, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actor := identity.UserID("member")
			if tc.tenant == "org-test-scope" {
				actor = "owner"
			}
			q := organization.MyTeamDirectoryQuery{TenantID: identity.TenantID(tc.tenant), ActorID: actor, OrganizationID: metadataOrganization, After: organization.ID(tc.after), Limit: tc.limit}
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
					page, err = repository.Read(f.ctx, organization.Query{Operation: organization.ListMyTeams, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, TeamCursor: tc.after, Limit: q.Limit})
				} else {
					page, err = repository.ReadMyTeamDirectory(f.ctx, q)
				}
				elapsed := time.Since(started)
				if err != nil || len(page.Teams) != tc.rows {
					t.Fatal("measured native directory changed exact outcome", err, len(page.Teams))
				}
				trace.mu.Lock()
				calls := trace.calls
				statement, arguments = trace.sql, slices.Clone(trace.args)
				trace.mu.Unlock()
				if statement == "" {
					t.Fatal("actual original directory SQL was not captured")
				}
				if originalSQL == "" {
					originalSQL = statement
				} else if originalSQL != statement {
					t.Fatal("selected directory changed original SQL")
				}
				t.Logf("sample%d returned=%d native-read=%s logical-SQL-calls=%d including actual current organization/membership/authority (1s read budget)", sample, len(page.Teams), elapsed, calls)
			}
			if len(arguments) != 6 {
				t.Fatal("unexpected original own-team SQL binding shape")
			}
			if bypass, ok := arguments[3].(bool); !ok || bypass {
				t.Fatal("own-team query selected manager visibility bypass")
			}
			connection, err := f.pool.Raw().Acquire(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			description, err := connection.Conn().Prepare(f.ctx, fmt.Sprintf("my_directory_maximum_%d", index), statement)
			connection.Release()
			if err != nil {
				t.Fatal(err)
			}
			kinds := make([]string, len(arguments))
			for n, value := range arguments {
				kinds[n] = fmt.Sprintf("%T", value)
			}
			var wire []byte
			measurement, err := f.pool.Raw().BeginTx(f.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal(err)
			}
			err = measurement.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement, arguments...).Scan(&wire)
			rollbackErr := measurement.Rollback(f.ctx)
			if err != nil || rollbackErr != nil {
				t.Fatal("read-only plan measurement/rollback", err, rollbackErr)
			}
			var plans []struct {
				Plan          rosterPlanNode
				ExecutionTime float64 `json:"Execution Time"`
			}
			if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode actual directory executed plan")
			}
			projection, err := json.Marshal(plans[0])
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("unchanged SQL=%s; Go-binding-types=%v; PostgreSQL-parameter-OIDs=%v; instrumented-plan=%s", statement, kinds, description.ParamOIDs, projection)
		})
	}
}
