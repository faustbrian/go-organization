//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type invitationGetMineTrace struct {
	mu   sync.Mutex
	sql  string
	args []any
}

func (t *invitationGetMineTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(q.SQL, "/* organization.invitation.get-mine */") {
		t.mu.Lock()
		t.sql, t.args = q.SQL, slices.Clone(q.Args)
		t.mu.Unlock()
	}
	return ctx
}

func (*invitationGetMineTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type invitationGetMinePlan struct {
	Kind     string                  `json:"Node Type"`
	Index    string                  `json:"Index Name"`
	Relation string                  `json:"Relation Name"`
	Rows     float64                 `json:"Actual Rows"`
	Loops    float64                 `json:"Actual Loops"`
	Removed  float64                 `json:"Rows Removed by Filter"`
	Hits     int                     `json:"Shared Hit Blocks"`
	Reads    int                     `json:"Shared Read Blocks"`
	Plans    []invitationGetMinePlan `json:"Plans"`
}

func (p invitationGetMinePlan) invitationAccess() (index string, examined float64) {
	if p.Relation == "invitations" {
		index, examined = p.Index, (p.Rows+p.Removed)*p.Loops
	}
	for _, child := range p.Plans {
		name, rows := child.invitationAccess()
		if name != "" {
			index = name
		}
		examined += rows
	}
	return index, examined
}

// All invitation data is synthetic retained metadata in a disposable local
// database. No issuance, authentication, delivery, or invitation state changes
// occur through application operations. Exercise the actual native directory
// and primary invitation schema for this trusted storage boundary.
func TestInvitationMineDetailRepositoryMatchesList(t *testing.T) {
	trace := new(invitationGetMineTrace)
	ctx, pool := invitationGetMineFixture(t, trace)
	base, err := NewRepository(pool, Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	// This repository path intentionally needs no delivery owner. The native
	// service's existing composition remains responsible for manager reads.
	repository := &InvitationRepository{organizations: base}
	q := organization.InvitationGetMineQuery{TenantID: "detail-fixture", RecipientID: "recipient", ID: "history-04096"}
	page, err := repository.ReadInvitationsMine(ctx, organization.InvitationListMineQuery{
		TenantID: q.TenantID, RecipientID: q.RecipientID, After: "history-04095", Limit: 1,
	})
	if err != nil || len(page.Invitations) != 2 || page.Invitations[0].ID != q.ID {
		t.Fatal("existing native recipient page", err)
	}
	var times []time.Duration
	for range 7 {
		start := time.Now()
		detail, err := repository.ReadInvitationMine(ctx, q)
		times = append(times, time.Since(start))
		if err != nil || len(detail.Invitations) != 1 || detail.Invitations[0] != page.Invitations[0] ||
			detail.Recipient != page.Recipient || detail.IdentifierAuthorityVersion != page.IdentifierAuthorityVersion || !reflect.DeepEqual(detail.Identifiers, page.Identifiers) {
			t.Fatal("native point selection differed from recipient-page metadata/authority", err)
		}
	}
	trace.mu.Lock()
	sql, args := trace.sql, slices.Clone(trace.args)
	trace.mu.Unlock()
	if sql == "" {
		t.Fatal("native detail query was not observed")
	}
	var wire []byte
	if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...).Scan(&wire); err != nil {
		t.Fatal("measure exact native statement", err)
	}
	var plans []struct {
		Plan invitationGetMinePlan
		MS   float64 `json:"Execution Time"`
	}
	if err := json.Unmarshal(wire, &plans); err != nil || len(plans) != 1 {
		t.Fatal("decode native detail plan", err)
	}
	index, examined := plans[0].Plan.invitationAccess()
	if plans[0].Plan.Rows != 1 || examined != 1 || index != "invitations_pkey" {
		t.Fatal("point selection must examine one invitation through tenant/ID primary key", index, examined)
	}
	var engine, columnTypes, indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_setting('server_version'),
 (SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='organization.invitations'::regclass AND attnum>0 AND NOT attisdropped),
 (SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename='invitations')`).Scan(&engine, &columnTypes, &indexes); err != nil {
		t.Fatal("installed native detail schema", err)
	}
	slices.Sort(times)
	t.Logf("PG %s; 8192 current-identifier retained invitations, one tenant/recipient; warm normal planner; columns=%s; indexes=%s", engine, columnTypes, indexes)
	t.Logf("exact statement bindings=%T,%T,%T,%T,%T; result=1 examined=%.0f buffers=%d server=%.3fms; seven native repository samples (directory+point) p50=%s max=%s; plan=%s", args[0], args[1], args[2], args[3], args[4], examined, plans[0].Plan.Hits+plans[0].Plan.Reads, plans[0].MS, times[3], times[6], wire)
}

func invitationGetMineFixture(t *testing.T, trace pgx.QueryTracer) (context.Context, *database.Pool) {
	t.Helper()
	dsn := os.Getenv("GOLIB_ORGANIZATION_TEST_POSTGRES_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" {
		t.Fatal("explicit isolated loopback PostgreSQL fixture required")
	}
	for _, fallback := range config.Fallbacks {
		if fallback.Host != config.Host || fallback.Port != config.Port {
			t.Fatal("loopback fixture cannot select another host")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	t.Cleanup(cancel)
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("connect to isolated local database")
	}
	id, err := identity.NewCommandID()
	if err != nil {
		_ = admin.Close(ctx)
		t.Fatal(err)
	}
	name := "invitation_detail_" + strings.ReplaceAll(string(id), "-", "_")
	quoted := pgx.Identifier{name}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE DATABASE "+quoted)
	_ = admin.Close(ctx)
	if err != nil {
		t.Fatal("create isolated detail database", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		admin, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Error("owned detail database cleanup connect", err)
			return
		}
		defer func() { _ = admin.Close(ctx) }()
		if _, err := admin.Exec(ctx, "DROP DATABASE "+quoted); err != nil {
			t.Error("owned detail database cleanup", err)
		}
	})
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database, c.ConnConfig.Tracer = name, trace
		return nil
	}})
	if err != nil {
		t.Fatal("connect to owned detail database", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error("owned detail pool cleanup", err)
		}
	})
	for _, source := range []migrations.Source{kernel.MigrationSource{}, MigrationSource{Version: 10}, InvitationMigrationSource{Version: 11}, InvitationRecipientIndexMigrationSource{Version: 12}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range history {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install native fixture history", err)
			}
		}
	}
	_, err = pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('detail-fixture','recipient','active',1),('detail-fixture','creator','active',1);
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES('detail-fixture','recipient','verified-email','email','synthetic-recipient@example.invalid',true,true,1,2,1,clock_timestamp());
INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES('detail-fixture','organization','synthetic','Synthetic fixture','active',1,1,1);
INSERT INTO organization.invitations(tenant_id,organization_id,invitation_id,recipient_user_id,recipient_identifier_id,recipient_identifier_version,created_by,role,state,version,created_at,expires_at,delivery_effect_id)
SELECT 'detail-fixture','organization','history-'||lpad(n::text,5,'0'),'recipient','verified-email',1,'creator','member','pending',1,date_trunc('second',clock_timestamp())-interval '1 hour',date_trunc('second',clock_timestamp())+interval '1 hour',repeat('0',64) FROM generate_series(1,8192) n;
ANALYZE organization.invitations`)
	if err != nil {
		t.Fatal("seed synthetic retained metadata", err)
	}
	return ctx, pool
}
