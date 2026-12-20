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

type roleDirectoryQueryTrace struct {
	mu    sync.Mutex
	calls int
	sql   string
	args  []any
}

func (r *roleDirectoryQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if strings.HasPrefix(q.SQL, "SELECT r.role_id,r.name,r.version::text,r.statements FROM organization.custom_roles") {
		r.sql, r.args = q.SQL, slices.Clone(q.Args)
	}
	return ctx
}
func (*roleDirectoryQueryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Measure only the unchanged native manager role query at the actual retained
// identity ceiling. No optimization, scale campaign or production claim.
func TestRoleDirectoryNativeBoundedOriginalQuery(t *testing.T) {
	f, _, _ := roleDirectoryNativeFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE organization.custom_roles,organization.role_bindings,organization.memberships`); err != nil {
		t.Fatal(err)
	}
	trace := new(roleDirectoryQueryTrace)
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
	var count int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),count(*) FROM organization.custom_roles WHERE tenant_id='org-test-basic'`).Scan(&server, &count); err != nil || count != 100 {
		t.Fatal("retained100 fixture", count, err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='organization.custom_roles'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename IN('custom_roles','role_bindings','memberships')`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PG%s actual100 retained dynamic identities at unchanged configured ceiling;3 static descriptors assembled by core; separate tenant has zero dynamic rows; normal planner/analyzed synthetic warm local cache/no concurrent load;columns=%s;indexes=%s", server, columns, indexes)
	var originalSQL string
	for index, tc := range []struct {
		name, tenant   string
		legacy, static bool
		rows           int
	}{
		{"legacy100", "org-test-basic", true, false, 100},
		{"selected-complete100", "org-test-basic", false, false, 100},
		{"selected-other-tenant", "org-test-scope", false, false, 0},
		{"selected-static-only", "org-test-basic", false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var statement string
			var arguments []any
			for sample := range 3 {
				trace.mu.Lock()
				trace.calls, trace.sql, trace.args = 0, "", nil
				trace.mu.Unlock()
				q := organization.RoleDirectoryQuery{TenantID: identity.TenantID(tc.tenant), ActorID: "owner", OrganizationID: metadataOrganization, Dynamic: !tc.static}
				started := time.Now()
				var view organization.View
				var err error
				if tc.legacy {
					view, err = repository.Read(f.ctx, organization.Query{Operation: organization.ListDynamicRoles, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, Limit: 100})
				} else {
					view, err = repository.ReadRoleDirectory(f.ctx, q)
				}
				elapsed := time.Since(started)
				if err != nil || len(view.DynamicRoles) != tc.rows || view.NextRoleCursor != "" {
					t.Fatal("bounded original read changed outcome", len(view.DynamicRoles), err)
				}
				trace.mu.Lock()
				calls := trace.calls
				statement, arguments = trace.sql, slices.Clone(trace.args)
				trace.mu.Unlock()
				t.Logf("sample%d returned=%d native-read=%s logical-SQL-calls=%d (1s owner budget)", sample, len(view.DynamicRoles), elapsed, calls)
				if tc.static {
					if statement != "" {
						t.Fatal("static-only read queried dynamic history")
					}
					continue
				}
				if statement == "" {
					t.Fatal("original manager query not captured")
				}
				if originalSQL == "" {
					originalSQL = statement
				} else if originalSQL != statement {
					t.Fatal("selected directory changed original role SQL")
				}
			}
			if tc.static {
				return
			}
			if len(arguments) != 6 {
				t.Fatal("manager query bind count")
			}
			if bypass, ok := arguments[3].(bool); !ok || !bypass {
				t.Fatal("original manager-only role.list selector changed")
			}
			connection, err := f.pool.Raw().Acquire(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			description, err := connection.Conn().Prepare(f.ctx, fmt.Sprintf("role_directory_%d", index), statement)
			connection.Release()
			if err != nil {
				t.Fatal(err)
			}
			kinds := make([]string, len(arguments))
			for n, value := range arguments {
				kinds[n] = fmt.Sprintf("%T", value)
			}
			measurement, err := f.pool.Raw().BeginTx(f.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal(err)
			}
			var wire []byte
			err = measurement.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement, arguments...).Scan(&wire)
			rollbackErr := measurement.Rollback(f.ctx)
			if err != nil || rollbackErr != nil {
				t.Fatal("read-only plan/rollback", err, rollbackErr)
			}
			if !json.Valid(wire) {
				t.Fatal("invalid executed plan")
			}
			t.Logf("unchanged SQL=%s;Go-binding-types=%v;PostgreSQL-parameter-OIDs=%v;instrumented-plan=%s", statement, kinds, description.ParamOIDs, wire)
		})
	}
}
