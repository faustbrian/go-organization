//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Reuse the existing real coordinator fixture, but abort this storage-only
// inspection before applying the directory feature. This is borrowed-Work proof,
// not evidence of password authentication or permission admission.
func activeMembershipWork(t *testing.T, f *orgFixture, tenant identity.TenantID) kernel.Work {
	t.Helper()
	owner, coordinator, registry := directoryTeamWorkCoordinator(t, f)
	input := directoryTeamInput()
	input.Scope.TenantID = tenant
	input.User.TenantID = tenant
	command, plan := directoryTeamNativeCommand(t, coordinator, registry, owner, input)
	spec, _ := command.Feature()
	reservation, result, err := coordinator.ReserveCommand(f.ctx, spec.Binding, command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("reserve real read Work", result.Outcome, err)
	}
	w, err := coordinator.Begin(f.ctx, reservation)
	if err != nil {
		t.Fatal("begin real read Work", err)
	}
	t.Cleanup(func() { _, _ = coordinator.Abort(w, identity.UnavailableError{}) })
	return w
}

type activeMembershipQueryCapture struct {
	work        kernel.Work
	sql         string
	args        []any
	calls       int
	replacement string
}

func (q *activeMembershipQueryCapture) Query(ctx context.Context, sql string, args ...any) (*kernel.WorkRows, error) {
	q.sql, q.args = sql, append([]any(nil), args...)
	q.calls++
	if q.replacement != "" {
		return q.work.Query(ctx, q.replacement)
	}
	return q.work.Query(ctx, sql, args...)
}

func seedActiveMembershipRows(t *testing.T, f *orgFixture, tenant string, count int) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
SELECT $1,'membership-'||lpad(n::text,6,'0'),'membership-'||n,'Membership fixture','active',1,1,1 FROM generate_series(1,$2::integer) n`, tenant, int32(count)); err != nil {
		t.Fatal("seed membership owners", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
SELECT tenant_id,organization_id,'member','member','active',7,11 FROM organization.organizations WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal("seed exact user memberships", err)
	}
}

func TestReadActiveUserMembershipsBorrowedWorkExactCompleteSet(t *testing.T) {
	f := newOrgFixture(t)
	const tenant = "org-test-basic"
	seedActiveMembershipRows(t, f, tenant, 6)
	seedActiveMembershipRows(t, f, "org-test-scope", 6)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state=CASE organization_id WHEN 'membership-000002' THEN 'archived' ELSE 'deleted' END WHERE tenant_id=$1 AND organization_id IN('membership-000002','membership-000003')`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET state='removed' WHERE tenant_id=$1 AND organization_id='membership-000004'`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET user_id='second' WHERE tenant_id=$1 AND organization_id='membership-000005'`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES
($1,'membership-Z','bytewise-uppercase','Bytewise uppercase','active',1,1,1),
($1,'membership-a','bytewise-lowercase','Bytewise lowercase','active',1,1,1),
($1,'membership-é','bytewise-unicode','Bytewise unicode','active',1,1,1)`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
SELECT tenant_id,organization_id,'member','owner','active',7,11 FROM organization.organizations WHERE tenant_id=$1 AND slug LIKE 'bytewise-%'`, tenant); err != nil {
		t.Fatal(err)
	}
	w := activeMembershipWork(t, f, tenant)
	// A same-transaction uncommitted role/version change must be visible. A
	// repository/pool substitution would return the committed values instead.
	if _, err := w.Exec(f.ctx, `UPDATE organization.memberships SET role='administrator',version=8 WHERE tenant_id=$1 AND organization_id='membership-000001'`, tenant); err != nil {
		t.Fatal(err)
	}
	query := &activeMembershipQueryCapture{work: w}
	got, err := organizationpg.ReadActiveUserMemberships(f.ctx, query, tenant, "member")
	want := []organization.Member{
		{TenantID: tenant, OrganizationID: "membership-000001", UserID: "member", Role: organization.RoleAdministrator, Version: 8, AuthorizationVersion: 11, Active: true},
		{TenantID: tenant, OrganizationID: "membership-000006", UserID: "member", Role: organization.RoleMember, Version: 7, AuthorizationVersion: 11, Active: true},
		{TenantID: tenant, OrganizationID: "membership-Z", UserID: "member", Role: organization.RoleOwner, Version: 7, AuthorizationVersion: 11, Active: true},
		{TenantID: tenant, OrganizationID: "membership-a", UserID: "member", Role: organization.RoleOwner, Version: 7, AuthorizationVersion: 11, Active: true},
		{TenantID: tenant, OrganizationID: "membership-é", UserID: "member", Role: organization.RoleOwner, Version: 7, AuthorizationVersion: 11, Active: true},
	}
	if err != nil || !reflect.DeepEqual(got, want) || query.calls != 1 {
		t.Fatal("read did not return exact current complete membership set", got, err, query.calls)
	}
	if len(query.args) != 2 || reflect.TypeOf(query.args[0]).Kind() != reflect.String || reflect.TypeOf(query.args[1]).Kind() != reflect.String || query.args[0] != string(tenant) || query.args[1] != "member" {
		t.Fatal("actual Work query did not bind exact Go strings", query.args)
	}
	for _, user := range []identity.UserID{"outsider", "absent"} {
		got, err = organizationpg.ReadActiveUserMemberships(f.ctx, w, tenant, user)
		if err != nil || got == nil || len(got) != 0 {
			t.Fatal("valid empty membership set is not explicit", user, got, err)
		}
	}
	got, err = organizationpg.ReadActiveUserMemberships(f.ctx, w, "org-test-target", "member")
	if err != nil || got == nil || len(got) != 0 {
		t.Fatal("unrelated tenant leaked memberships", got, err)
	}
}

func TestReadActiveUserMembershipsBorrowedWorkBoundaryAndFailures(t *testing.T) {
	f := newOrgFixture(t)
	const tenant = "org-test-basic"
	seedActiveMembershipRows(t, f, tenant, 65)
	w := activeMembershipWork(t, f, tenant)
	got, err := organizationpg.ReadActiveUserMemberships(f.ctx, w, tenant, "member")
	if !errors.Is(err, organization.ErrLimit) || got != nil {
		t.Fatal("overflow exposed a membership prefix", got, err)
	}
	if _, err := w.Exec(f.ctx, `UPDATE organization.memberships SET state='removed' WHERE tenant_id=$1 AND organization_id='membership-000065'`, tenant); err != nil {
		t.Fatal("overflow left the borrowed cursor open", err)
	}
	got, err = organizationpg.ReadActiveUserMemberships(f.ctx, w, tenant, "member")
	if err != nil || len(got) != 64 || got[0].OrganizationID != "membership-000001" || got[63].OrganizationID != "membership-000064" {
		t.Fatal("exact cap was truncated or rejected", len(got), err)
	}
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	got, err = organizationpg.ReadActiveUserMemberships(cancelled, w, tenant, "member")
	if !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled read returned facts", got, err)
	}
}

func TestReadActiveUserMembershipsRejectsInvalidRowsWithoutPrefix(t *testing.T) {
	f := newOrgFixture(t)
	w := activeMembershipWork(t, f, "org-test-basic")
	// A trusted reader must still reject malformed dependency output. Native
	// storage constraints normally prevent these values; the replacement reader
	// returns genuine WorkRows so conversion and cursor cleanup remain real.
	for _, tc := range []struct {
		name string
		row  string
	}{
		{name: "foreign-tenant", row: `'other','member','membership-000002','member','1','1'`},
		{name: "foreign-user", row: `'org-test-basic','second','membership-000002','member','1','1'`},
		{name: "invalid-id", row: `'org-test-basic','member','bad id','member','1','1'`},
		{name: "invalid-role", row: `'org-test-basic','member','membership-000002','superuser','1','1'`},
		{name: "zero-version", row: `'org-test-basic','member','membership-000002','member','0','1'`},
		{name: "invalid-authority", row: `'org-test-basic','member','membership-000002','member','1','18446744073709551616'`},
		{name: "noncanonical-version", row: `'org-test-basic','member','membership-000002','member','01','1'`},
		{name: "duplicate-id", row: `'org-test-basic','member','membership-000001','member','1','1'`},
		{name: "descending-id", row: `'org-test-basic','member','membership-000000','member','1','1'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := &activeMembershipQueryCapture{work: w, replacement: `SELECT 'org-test-basic'::text,'member'::text,'membership-000001'::text,'member'::text,'1'::text,'1'::text UNION ALL SELECT ` + tc.row}
			got, err := organizationpg.ReadActiveUserMemberships(f.ctx, query, "org-test-basic", "member")
			if !errors.Is(err, organization.ErrUnavailable) || got != nil {
				t.Fatal("invalid dependency rows disclosed a prefix", got, err)
			}
		})
	}
	if got, err := organizationpg.ReadActiveUserMemberships(f.ctx, w, "org-test-basic", "member"); err != nil || got == nil || len(got) != 0 {
		t.Fatal("invalid rows left borrowed cursor open", got, err)
	}
}

func TestReadActiveUserMembershipsScaledQueryEvidence(t *testing.T) {
	f := newOrgFixture(t)
	const tenant = "org-test-basic"
	seedActiveMembershipRows(t, f, tenant, 20000)
	seedActiveMembershipRows(t, f, "org-test-scope", 2000)
	// Dense archived candidates distinguish bounded output from examined work;
	// sparse and no-match users exercise the existing user-prefixed index.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET user_id=CASE WHEN organization_id<='membership-000064' THEN 'owner' WHEN organization_id='membership-020000' THEN 'second' ELSE 'member' END WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='archived' WHERE tenant_id=$1 AND organization_id BETWEEN 'membership-000065' AND 'membership-019934'`, tenant); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"organization.memberships", "organization.organizations"} {
		if _, err := f.pool.Raw().Exec(f.ctx, "ANALYZE "+table); err != nil {
			t.Fatal(err)
		}
	}
	var version string
	if err := f.pool.Raw().QueryRow(f.ctx, "SHOW server_version").Scan(&version); err != nil {
		t.Fatal(err)
	}
	t.Logf("isolated synthetic query context: PostgreSQL %s; 22000 organizations/memberships, tenant skew20000/2000; user dense64/sparse1/no-match/overflow65; no production latency claim", version)
	for _, tc := range []struct {
		name string
		user identity.UserID
		ids  []organization.ID
	}{
		{name: "dense-cap", user: "owner"},
		{name: "sparse", user: "second", ids: []organization.ID{"membership-020000"}},
		{name: "no-match", user: "outsider", ids: []organization.ID{}},
		{name: "overflow-with-archived-prefix", user: "member"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := activeMembershipWork(t, f, tenant)
			query := &activeMembershipQueryCapture{work: w}
			var durations []time.Duration
			for sample := range 4 {
				start := time.Now()
				got, err := organizationpg.ReadActiveUserMemberships(f.ctx, query, tenant, tc.user)
				elapsed := time.Since(start)
				if tc.user == "member" {
					if !errors.Is(err, organization.ErrLimit) || got != nil {
						t.Fatal("scaled overflow exposed prefix", got, err)
					}
				} else {
					want := tc.ids
					if tc.user == "owner" {
						want = make([]organization.ID, 64)
						for i := range want {
							want[i] = organization.ID(fmt.Sprintf("membership-%06d", i+1))
						}
					}
					if err != nil || got == nil || len(got) != len(want) {
						t.Fatal("scaled exact set", len(got), len(want), err)
					}
					for i, member := range got {
						if member != (organization.Member{TenantID: tenant, OrganizationID: want[i], UserID: tc.user, Role: organization.RoleMember, Version: 7, AuthorizationVersion: 11, Active: true}) {
							t.Fatal("scaled changed membership", member)
						}
					}
				}
				if sample > 0 {
					durations = append(durations, elapsed)
				}
			}
			if len(query.args) != 2 {
				t.Fatal("unexpected executed bindings", query.args)
			}
			for _, arg := range query.args {
				if _, ok := arg.(string); !ok {
					t.Fatalf("native binding must be Go string, got %T", arg)
				}
			}
			// Work intentionally excludes EXPLAIN from its command allowlist.
			// Model its fixed string encoding (work_values.go: TextOID/binary,
			// unmodified string bytes) in a separate diagnostic transaction.
			// The measured invocations above are actual Work; these plans are not.
			diagnostic, cancel := context.WithTimeout(f.ctx, 3*time.Second)
			defer cancel()
			tx, err := f.pool.Raw().BeginTx(diagnostic, pgx.TxOptions{AccessMode: pgx.ReadOnly})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
				defer stop()
				if err := tx.Rollback(cleanup); err != nil {
					t.Error("diagnostic transaction cleanup", err)
				}
			}()
			values := [][]byte{[]byte(query.args[0].(string)), []byte(query.args[1].(string))}
			oids := []uint32{pgtype.TextOID, pgtype.TextOID}
			formats := []int16{pgtype.BinaryFormatCode, pgtype.BinaryFormatCode}
			var plans []string
			for range 2 {
				rows := pgx.RowsFromResultReader(pgtype.NewMap(), tx.Conn().PgConn().ExecParams(diagnostic, "EXPLAIN (ANALYZE,BUFFERS) "+query.sql, values, oids, formats, nil))
				plans = nil
				for rows.Next() {
					var line string
					if err := rows.Scan(&line); err != nil {
						rows.Close()
						t.Fatal(err)
					}
					plans = append(plans, line)
				}
				rows.Close()
				if err := rows.Err(); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("actual SQL %s; Go bindings %T/%T; warm borrowed-Work client samples %v; warm diagnostic EXPLAIN in separate read-only transaction, modeled Work text OIDs %v/binary formats %v:\n%s", query.sql, query.args[0], query.args[1], durations, oids, formats, strings.Join(plans, "\n"))
		})
	}
}
