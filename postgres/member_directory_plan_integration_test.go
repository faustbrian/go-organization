//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestMemberDirectoryNativeMaximumBindingBudget(t *testing.T) {
	f, _, _ := memberDirectoryNativeFixture(t)
	// Bounded retained population:1000 active members and2000 removed records
	// in one hot scope plus a separate tenant. This measures the new page bound
	// and metadata fence, not writer quotas, production scale or an optimization.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'org-test-basic','directory-'||lpad(n::text,3,'0'),'active',1 FROM generate_series(201,996) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT 'org-test-basic',$1,'directory-'||lpad(n::text,3,'0'),'member','active',1,1 FROM generate_series(201,996) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'org-test-basic','aaa-retired-'||lpad(n::text,4,'0'),'active',1 FROM generate_series(201,1999) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT 'org-test-basic',$1,'aaa-retired-'||lpad(n::text,4,'0'),'member','removed',2,2 FROM generate_series(201,1999) n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET member_count=1000 WHERE tenant_id='org-test-basic'; ANALYZE organization.memberships`); err != nil {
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
	var active, removed int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),count(*)FILTER(WHERE state='active'),count(*)FILTER(WHERE state='removed') FROM organization.memberships WHERE tenant_id='org-test-basic'`).Scan(&server, &active, &removed); err != nil {
		t.Fatal(err)
	}
	if active != 1000 || removed != 2000 {
		t.Fatal("controlled active/retained population mismatch", active, removed)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='organization.memberships'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename='memberships'`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PG%s hot scope1000active+2000removed,separate tenant2active; original unfiltered safe projection; analyzed fixture,normal planner,warm cache,no concurrent load; columns=%s; indexes=%s", server, columns, indexes)
	var originalSQL string
	for index, tc := range []struct {
		name, tenant, after string
		limit               uint32
		legacy              bool
		rows                int
	}{
		{"legacy100", "org-test-basic", "", 100, true, 100},
		{"selected200", "org-test-basic", "", 200, false, 200},
		{"selected-deep", "org-test-basic", "directory-950", 200, false, 49},
		{"selected-no-match", "org-test-basic", "zz", 200, false, 0},
		{"selected-other-tenant", "org-test-scope", "", 200, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := organization.MemberDirectoryQuery{TenantID: identity.TenantID(tc.tenant), ActorID: "owner", OrganizationID: metadataOrganization, After: identity.UserID(tc.after), Limit: tc.limit}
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
					page, err = repository.Read(f.ctx, organization.Query{Operation: organization.ListMembers, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, Cursor: q.After, Limit: q.Limit})
				} else {
					page, err = repository.ReadMemberDirectory(f.ctx, q)
				}
				elapsed := time.Since(started)
				if err != nil || len(page.Members) != tc.rows {
					t.Fatal("measured member projection changed exact outcome", err, len(page.Members))
				}
				trace.mu.Lock()
				calls := trace.calls
				statement, arguments = trace.sql, slices.Clone(trace.args)
				trace.mu.Unlock()
				if statement == "" {
					t.Fatal("actual original member statement not captured")
				}
				if originalSQL == "" {
					originalSQL = statement
				} else if statement != originalSQL {
					t.Fatal("selected member directory changed original SQL")
				}
				t.Logf("sample%d returned=%d native-read=%s logical-SQL-calls=%d including primary metadata/fence (1s native budget)", sample, len(page.Members), elapsed, calls)
			}
			connection, err := f.pool.Raw().Acquire(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			description, err := connection.Conn().Prepare(f.ctx, fmt.Sprintf("member_directory_%d", index), statement)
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
				t.Fatal("read-only plan measurement/rollback", err, rollbackErr)
			}
			var plans []struct {
				Plan          memberSearchPlanNode
				ExecutionTime float64 `json:"Execution Time"`
			}
			if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
				t.Fatal("decode actual member plan")
			}
			projection, err := json.Marshal(plans[0])
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("unchanged SQL=%s; Go-binding-types=%v; PostgreSQL-parameter-OIDs=%v; instrumented-plan=%s", statement, kinds, description.ParamOIDs, projection)
		})
	}
}
