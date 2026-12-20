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

	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

type invitationStatusTrace struct {
	mu    sync.Mutex
	calls int
	sql   string
	args  []any
}

func (r *invitationStatusTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if strings.Contains(q.SQL, "FROM organization.invitations") && strings.Contains(q.SQL, "ORDER BY invitation_id") {
		r.sql, r.args = q.SQL, slices.Clone(q.Args)
	}
	return ctx
}

func (*invitationStatusTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (r *invitationStatusTrace) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls, r.sql, r.args = 0, "", nil
}

func (r *invitationStatusTrace) snapshot() (int, string, []any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls, r.sql, slices.Clone(r.args)
}

type invitationStatusPlanNode struct {
	Loops    float64                    `json:"Actual Loops"`
	Kind     string                     `json:"Node Type"`
	Index    string                     `json:"Index Name,omitempty"`
	Rows     float64                    `json:"Actual Rows"`
	Removed  float64                    `json:"Rows Removed by Filter,omitempty"`
	Hits     int                        `json:"Shared Hit Blocks"`
	Reads    int                        `json:"Shared Read Blocks"`
	Sort     string                     `json:"Sort Method,omitempty"`
	Children []invitationStatusPlanNode `json:"Plans,omitempty"`
}

func TestInvitationStatusListNativeQueryPlan(t *testing.T) {
	trace := new(invitationStatusTrace)
	f, repository, org, cutoff := invitationStatusRepositoryFixture(t, trace)
	_, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.invitations(tenant_id,organization_id,invitation_id,recipient_user_id,recipient_identifier_id,recipient_identifier_version,created_by,role,state,version,created_at,expires_at,accepted_at,delivery_effect_id)
 SELECT 'org-test-basic',$1,'history-'||lpad(n::text,6,'0'),'member','recipient-email',1,'owner','member','accepted',2,$2,$3,$4,
 (SELECT delivery_effect_id FROM organization.invitations WHERE tenant_id='org-test-basic' AND invitation_id='invitation-a-accepted')
 FROM generate_series(1,20000) n`, string(org), cutoff.Add(-time.Hour), cutoff.Add(time.Hour), cutoff.Add(-30*time.Minute))
	if err != nil {
		t.Fatal("install bounded historical invitation distribution", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM organization.invitations WHERE tenant_id='org-test-basic' AND invitation_id='invitation-f-rejected'; ANALYZE organization.invitations`); err != nil {
		t.Fatal(err)
	}
	var server, columns, indexes string
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),count(*) FROM organization.invitations`).Scan(&server, &rows); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='organization.invitations'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename='invitations'`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PG%s controlled rows=%d; accepted=20001,pending=3(including1 naturally expired),cancelled=1,expired=1,rejected=0; one hot tenant/organization; no concurrent load; seeded warm pages, normal planner; columns=%s; indexes=%s", server, rows, columns, indexes)
	for index, tc := range []struct {
		name     string
		statuses []organization.InvitationStatus
		after    organization.ID
		limit    uint32
		rows     int
	}{
		{"legacy", nil, "", 1, 1},
		{"sparse-pending", []organization.InvitationStatus{organization.InvitationPending}, "", 1, 1},
		{"sparse-expired", []organization.InvitationStatus{organization.InvitationExpired}, "", 1, 1},
		{"dense-accepted", []organization.InvitationStatus{organization.InvitationAccepted}, "", 1, 1},
		{"dense-accepted-maximum", []organization.InvitationStatus{organization.InvitationAccepted}, "", 200, 200},
		{"no-match", []organization.InvitationStatus{organization.InvitationRejected}, "", 1, 0},
		{"mixed-deep-page", []organization.InvitationStatus{organization.InvitationPending, organization.InvitationExpired}, "history-019950", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := organization.InvitationQuery{Operation: organization.InvitationList, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: org, Cursor: tc.after, Limit: tc.limit, Statuses: tc.statuses}
			if len(q.Statuses) != 0 {
				q.StatusAt = cutoff
			}
			var statement string
			var arguments []any
			for sample := range 3 {
				trace.reset()
				started := time.Now()
				page, err := repository.ListInvitations(f.ctx, q)
				elapsed := time.Since(started)
				if err != nil || len(page.Invitations) != tc.rows {
					t.Fatal("native measured page changed its outcome", err)
				}
				count, sql, args := trace.snapshot()
				if sql == "" {
					t.Fatal("actual native invitation statement was not captured")
				}
				statement, arguments = sql, args
				t.Logf("sample%d returned=%d native-read=%s logical-SQL-calls=%d (includes current owner and per-result delivery reads; 1s native read budget)", sample, len(page.Invitations), elapsed, count)
			}
			connection, err := f.pool.Raw().Acquire(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			description, err := connection.Conn().Prepare(f.ctx, fmt.Sprintf("invitation_status_%d", index), statement)
			connection.Release()
			if err != nil {
				t.Fatal("describe actual native parameter types", err)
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
				Plan          invitationStatusPlanNode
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
