//go:build integration

package postgres_test

import (
	"context"
	"strings"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestOAuth2ProviderRoleSnapshotPointQueryPlans(t *testing.T) {
	f := newSnapshotRoleStore(t)
	steps, err := (organizationpg.ProviderRoleSnapshotMigrationSource{Version: 307, ValidationVersion: 308}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		f.history = append(f.history, step)
		f.migrate(t, f.history)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
SELECT 'tenant','skew-'||n,'active',1 FROM generate_series(1,10000) n;
INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
SELECT 'tenant','org','skew-'||n,'member','active',3,12 FROM generate_series(1,10000) n;
INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids)
SELECT 'tenant','org','skew-'||n,'legacy',9,5,3,'2026-01-01 00:00:00+00','2026-01-01 00:00:01+00','{}' FROM generate_series(1,10000) n;
UPDATE organization.organizations SET member_count=10002 WHERE tenant_id='tenant' AND organization_id='org';
ANALYZE organization.provider_role_grants;`); err != nil {
		t.Fatal(err)
	}
	input, member := snapshotStoreInput(t, "snapshot")
	update := snapshotStoreUpdate(t, input, member)
	write, args, err := organizationpg.OAuth2RoleSnapshotStoreStatement(update)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, write, args...); err != nil {
		t.Fatal(err)
	}
	var version string
	var volume int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),(SELECT count(*) FROM organization.provider_role_grants)`).Scan(&version, &volume); err != nil {
		t.Fatal(err)
	}
	t.Logf("engine=%s grant rows=%d; real PK/domain/foreign-key schema; one dense tenant with 10000 distinct member keys; warm isolated cache, no concurrent writers", version, volume)
	for _, item := range []struct{ name, query, provider, user string }{
		{"issuer baseline", organizationpg.IssuerRoleGrantReadStatement(), "legacy", "member"},
		{"snapshot match", organizationpg.OAuth2RoleSnapshotReadStatement(), "snapshot", "member"},
		{"snapshot absent", organizationpg.OAuth2RoleSnapshotReadStatement(), "snapshot", "absent-member"},
	} {
		bindings := []any{"tenant", "org", item.user, item.provider}
		var plan []byte
		if err := f.pool.Raw().QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+item.query, bindings...).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(plan), "provider_role_grants_pkey") {
			t.Fatal("point query lost its exact primary-key access path", string(plan))
		}
		var elapsed time.Duration
		for range 3 {
			started := time.Now()
			rows, err := f.pool.Raw().Query(f.ctx, item.query, bindings...)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for rows.Next() {
				count++
			}
			rows.Close()
			if rows.Err() != nil {
				t.Fatal(rows.Err())
			}
			elapsed += time.Since(started)
			want := 1
			if item.name == "snapshot absent" {
				want = 0
			}
			if count != want {
				t.Fatal("unexpected point-query result", count)
			}
		}
		t.Logf("%s: bindings=(%T,%T,%T,%T), three executions=%s; plan=%s", item.name, bindings[0], bindings[1], bindings[2], bindings[3], elapsed, plan)
	}
	input.OriginalFlowStartedAt = input.OriginalFlowStartedAt.Add(time.Microsecond)
	snapshotSQL, snapshotArgs, err := organizationpg.OAuth2RoleSnapshotStoreStatement(snapshotStoreUpdate(t, input, member))
	if err != nil {
		t.Fatal(err)
	}
	issuer := input
	issuer.Scope.ProviderID = "legacy"
	issuer.TimeEvidence = nil
	issuer.AssertedAt = time.Now().UTC().Truncate(time.Second)
	issuerSet, err := organization.NewProviderRoleGrantSet(issuer)
	if err != nil {
		t.Fatal(err)
	}
	issuerUpdate, err := organizationpg.NewProviderRoleGrantUpdate(issuerSet, member, 9, 12)
	if err != nil {
		t.Fatal(err)
	}
	issuerSQL, issuerArgs, err := organizationpg.IssuerRoleGrantStoreStatement(issuerUpdate)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		name, query string
		args        []any
	}{{"issuer baseline upsert", issuerSQL, issuerArgs}, {"snapshot upsert", snapshotSQL, snapshotArgs}} {
		var elapsed time.Duration
		for iteration := 0; iteration < 3; iteration++ {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			var plan []byte
			started := time.Now()
			err = tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+item.query, item.args...).Scan(&plan)
			elapsed += time.Since(started)
			rollback, stop := context.WithTimeout(context.Background(), 3*time.Second)
			rollbackErr := tx.Rollback(rollback)
			stop()
			if err != nil || rollbackErr != nil {
				t.Fatal("measured isolated write did not roll back", err, rollbackErr)
			}
			if !strings.Contains(string(plan), "provider_role_grants_pkey") {
				t.Fatal("upsert lost its exact conflict arbiter", string(plan))
			}
			if iteration == 0 {
				t.Logf("%s: actual numeric bindings=(%T,%T,%T), flow=%T, remaining=%d; plan=%s", item.name, item.args[4], item.args[5], item.args[6], item.args[7], len(item.args)-8, plan)
			}
		}
		t.Logf("%s: three instrumented executions=%s (transaction setup/rollback excluded)", item.name, elapsed)
	}
}
