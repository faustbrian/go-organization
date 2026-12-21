//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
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

// Capture the actual ordinary pgx query, not an interpolated SQL approximation.
// Other queries may include authentication material: count them, never retain
// their SQL arguments. Work wire instrumentation is unnecessary for this read.
type deletionArchiveTimeTrace struct {
	mu      sync.Mutex
	enabled bool
	queries int
	targets []pgx.TraceQueryStartData
}

func (trace *deletionArchiveTimeTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if trace.enabled {
		trace.queries++
		if strings.HasPrefix(data.SQL, "SELECT lifecycle_changed_at FROM organization.organizations WHERE tenant_id=") {
			trace.targets = append(trace.targets, pgx.TraceQueryStartData{SQL: data.SQL, Args: append([]any(nil), data.Args...)})
		}
	}
	return ctx
}
func (*deletionArchiveTimeTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// This opt-in proof measures just the one new PK-scoped SELECT. It does not
// repeat the prior custody/replay/denial acceptance or claim a production SLA.
func TestDeletionPlanNativeArchiveTimePointQuery(t *testing.T) {
	if os.Getenv("GOLIB_ORGANIZATION_DELETION_PLAN_QUERY_PROOF") != "1" {
		t.Skip("explicit isolated archive-time query proof only")
	}
	f := deletionPlanFixture(t)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	archive := lifecycleCommand(t, f, tenant, organization.Archive)
	commitRole(t, f.orgFixture, archive, nil)
	view := lifecycleSnapshot(t, f, tenant)
	var archiveTime time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT lifecycle_changed_at FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, tenant, string(metadataOrganization)).Scan(&archiveTime); err != nil {
		t.Fatal(err)
	}
	// Legacy corpus only: 90/10 tenant skew, 75% archived, one genuine selected
	// archived organization/owner. No synthetic row is claimed as a producer.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,lifecycle_reason,lifecycle_changed_at)
SELECT CASE WHEN n<=18000 THEN $1 ELSE $2 END,'query-org-'||n,'query-org-'||n,'Query corpus',
 CASE WHEN n%4=0 THEN 'active' ELSE 'archived' END,3,1,1,
 CASE WHEN n%4=0 THEN NULL ELSE 'maintenance' END,
 CASE WHEN n%4=0 THEN NULL ELSE $3::timestamptz END
FROM generate_series(1,20000) n`, tenant, transferTenants["org-test-scope"], archiveTime); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE organization.organizations`); err != nil {
		t.Fatal(err)
	}
	trace := new(deletionArchiveTimeTrace)
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 1, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database, config.ConnConfig.Tracer = f.database, trace
		config.ConnConfig.RuntimeParams["statement_timeout"] = "1500ms"
		config.ConnConfig.RuntimeParams["lock_timeout"] = "500ms"
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	traced := *f.orgFixture
	traced.pool = pool
	traced.compose(t)
	native := &ownerFixture{orgFixture: &traced, proofOwner: f.proofOwner}
	cascade, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("archive-time-point-query-proof"))
	if err != nil {
		t.Fatal(err)
	}
	r := organizationpg.DeletionPlanRequest{Authentication: f.auth(tenant, "owner"), IdempotencyKey: key, Key: organization.DeletionPlanKey{TenantID: identity.TenantID(tenant), OrganizationID: metadataOrganization, CascadeID: cascade, Generation: 1}, OrganizationVersion: view.Organization.Version, CorrelationID: "archive-time-query", Proof: issueLifecycleProof(t, f.ctx, f.proofOwner, f.auth(tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete)}
	service := nativeDeletionPlanService(t, native)
	trace.enabled = true
	started := time.Now()
	retained, err := service.Retain(f.ctx, r)
	operationElapsed := time.Since(started)
	trace.mu.Lock()
	trace.enabled = false
	targets, queries := trace.targets, trace.queries
	trace.mu.Unlock()
	if err != nil {
		t.Fatal("native original point query", err)
	}
	_, plan, err := retained.Original()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := plan.Spec()
	if err != nil || !spec.ArchivedAt.Equal(archiveTime) {
		t.Fatal("actual original archive time changed", err)
	}
	if len(targets) != 1 || len(targets[0].Args) != 3 {
		t.Fatal("new query amplification or unexpected binding shape", len(targets))
	}
	query := targets[0]
	for i, arg := range query.Args {
		if _, ok := arg.(string); !ok {
			t.Fatalf("binding $%d changed native type %T", i+1, arg)
		}
	}
	if query.Args[0] != tenant || query.Args[1] != string(metadataOrganization) || query.Args[2] != strconv.FormatUint(view.Organization.Version, 10) {
		t.Fatal("captured bindings are not the actual original archive scope")
	}
	connection, err := pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	description, describeErr := connection.Conn().Prepare(f.ctx, "organization_archive_time_point", query.SQL)
	connection.Release()
	if describeErr != nil {
		t.Fatal(describeErr)
	}
	if len(description.ParamOIDs) != 3 || description.ParamOIDs[2] != 1700 {
		t.Fatal("native canonical decimal version did not bind as numeric", description.ParamOIDs)
	}
	var engine, columns, indexes string
	var count int64
	if err := pool.Raw().QueryRow(f.ctx, `SELECT version(),(SELECT count(*) FROM organization.organizations),
 (SELECT string_agg(column_name||':'||coalesce(domain_schema||'.'||domain_name,udt_name),', ' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='organization' AND table_name='organizations'),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename='organizations')`).Scan(&engine, &count, &columns, &indexes); err != nil || count != 20001 {
		t.Fatal("representative archive corpus", count, err)
	}
	t.Logf("exact native SQL=%s; Go bindings=string,string,string; server parameter OIDs=%v; tenant=%s organization=%s version=%s; actual archive time=%s", query.SQL, description.ParamOIDs, query.Args[0], query.Args[1], query.Args[2], archiveTime.UTC().Format(time.RFC3339Nano))
	t.Logf("isolated engine=%s; rows=%d; synthetic legacy corpus20k,90/10 tenant skew,75%% archived; one genuine selected archive; warm local single client; columns=%s; indexes=%s", engine, count, columns, indexes)
	t.Logf("one Retain end-to-end=%s; new SELECT/candidate=1; traced organization/coordinator statements=%d (borrowed session/proof pools excluded from this count); new statement has no predecessor; incremental warm cost below, no invented baseline or production claim", operationElapsed, queries)
	for _, tc := range []struct {
		name  string
		args  []any
		found bool
	}{
		{"exact-archived", query.Args, true},
		{"missing-organization", []any{tenant, "query-missing-org", query.Args[2]}, false},
		{"other-tenant", []any{transferTenants["org-test-scope"], query.Args[1], query.Args[2]}, false},
		{"stale-version", []any{tenant, query.Args[1], strconv.FormatUint(view.Organization.Version+1, 10)}, false},
		{"active-state", []any{tenant, "query-org-4", "3"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var encoded []byte
			if err := pool.Raw().QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query.SQL, tc.args...).Scan(&encoded); err != nil {
				t.Fatal(err)
			}
			var report []struct{ Plan directoryMembershipPlan }
			if err := json.Unmarshal(encoded, &report); err != nil || len(report) != 1 || report[0].Plan.examined() > 1 || strings.Contains(string(encoded), `"Node Type": "Seq Scan"`) || !strings.Contains(string(encoded), "organizations_pkey") {
				t.Fatalf("archive point query did not retain bounded PK access: %s (%v)", encoded, err)
			}
			t.Logf("plan=%s", encoded)
			var samples [3]time.Duration
			for i := range samples {
				started := time.Now()
				var at time.Time
				err := pool.Raw().QueryRow(f.ctx, query.SQL, tc.args...).Scan(&at)
				samples[i] = time.Since(started)
				if tc.found && (err != nil || !at.Equal(archiveTime)) || !tc.found && !errors.Is(err, pgx.ErrNoRows) {
					t.Fatal("exact archive-time result", err)
				}
			}
			t.Logf("three plain warm client+decode samples=%v; server execution/buffers recorded in plan; max one PK tuple examined; no sort/pagination applicable", samples)
		})
	}
}
