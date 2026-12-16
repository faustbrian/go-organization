//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func installPrivacyVisibility(t *testing.T, f *orgFixture) {
	t.Helper()
	additional, err := (organizationpg.PrivacyExportVisibilityMigrationSource{Version: 12000}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(append(append(migrationList(nil), f.history...), additional...), backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("native optional visibility installation or replay failed", err)
		}
	}
}

// The partition and its visibility are selected by one READ COMMITTED statement.
// This is an owning storage proof, not a second privacy coordinator or renderer.
const privacyVisibilityPartitionSQL = `WITH visibility AS (
 SELECT coalesce(t.privacy_export_visibility,i.baseline) AS position
 FROM organization.privacy_export_visibility_installation i
 LEFT JOIN organization.tenant_locks t ON t.tenant_id=$1
 WHERE i.singleton AND (t.tenant_id IS NOT NULL OR NOT EXISTS (
  SELECT 1 FROM organization.organizations WHERE tenant_id=$1
 ))
)
SELECT position::text,coalesce((
 SELECT jsonb_agg(jsonb_build_array(o.organization_id,o.name,o.slug,o.state,m.user_id,m.role,m.state) ORDER BY o.organization_id)
 FROM organization.memberships m JOIN organization.organizations o USING(tenant_id,organization_id)
 WHERE m.tenant_id=$1 AND m.user_id=$2
),'[]'::jsonb)::text
FROM visibility WHERE $3::numeric IS NULL OR position=$3::numeric`

func privacyVisibilityPartition(t *testing.T, f *orgFixture, tenant, user string) (uint64, string) {
	t.Helper()
	var position, partition string
	if err := f.pool.Raw().QueryRow(f.ctx, privacyVisibilityPartitionSQL, tenant, user, nil).Scan(&position, &partition); err != nil {
		t.Fatal("native projection has no qualified positive visibility", err)
	}
	value, err := strconv.ParseUint(position, 10, 64)
	if err != nil || value == 0 || !json.Valid([]byte(partition)) {
		t.Fatal("native projection visibility is invalid", err)
	}
	return value, partition
}

func TestPrivacyExportVisibilityRetainedMembership(t *testing.T) {
	f := newOrgFixture(t, organizationpg.PrivacyExportVisibilityMigrationSource{Version: 301})
	const tenant = "org-test-basic"
	f.create(t, tenant)
	initial, empty := privacyVisibilityPartition(t, f, tenant, "second")
	if empty != "[]" {
		t.Fatal("never-written subject has invented membership")
	}
	f.add(t, tenant, "second", organization.RoleMember, 1)
	added, member := privacyVisibilityPartition(t, f, tenant, "second")
	if added <= initial || !strings.Contains(member, `"member", "active"`) {
		t.Fatal("native member insertion did not become visible", member)
	}
	prepared, err := f.service.PrepareUpdateMember(f.ctx, roleRequest(t, f, tenant, "owner", "second", 2, 1, organization.RoleAdministrator), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.service.Execute(f.ctx, prepared); err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native role update did not commit", err)
	}
	changed, administrator := privacyVisibilityPartition(t, f, tenant, "second")
	if changed <= added || !strings.Contains(administrator, `"administrator", "active"`) {
		t.Fatal("native retained role update did not become visible", administrator)
	}
	remove, err := f.service.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: f.auth(tenant, "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, UserID: "second", OrganizationVersion: 3, MemberVersion: 2, CorrelationID: "privacy-retained-member"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.service.Execute(f.ctx, remove); err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native removal did not commit", err)
	}
	removed, retained := privacyVisibilityPartition(t, f, tenant, "second")
	if removed <= changed || !strings.Contains(retained, `"administrator", "removed"`) {
		t.Fatal("removed membership was lost or stamped with the old visibility", retained)
	}
	rejoin, err := f.service.PrepareAddMember(f.ctx, organization.MemberRequest{Authentication: f.auth(tenant, "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, UserID: "second", Role: organization.RoleMember, OrganizationVersion: 4, MemberVersion: 3, CorrelationID: "privacy-retained-rejoin"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.service.Execute(f.ctx, rejoin); err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native reactivation did not commit", err)
	}
	rejoined, active := privacyVisibilityPartition(t, f, tenant, "second")
	if rejoined <= removed || !strings.Contains(active, `"member", "active"`) {
		t.Fatal("native retained membership reactivation did not advance", active)
	}
}

func TestPrivacyExportVisibilityNativeMetadata(t *testing.T) {
	f := newOrgFixture(t)
	const tenant = "org-test-basic"
	f.create(t, tenant)
	f.add(t, tenant, "second", organization.RoleMember, 1)
	installPrivacyVisibility(t, f)
	before, oldPartition := privacyVisibilityPartition(t, f, tenant, "second")
	prepared, err := f.service.PrepareUpdate(f.ctx, metadataRequest(t, f, tenant, "owner", 2), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.service.Execute(f.ctx, prepared)
	if err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native owner metadata mutation did not commit", err)
	}
	after, current := privacyVisibilityPartition(t, f, tenant, "second")
	if after <= before || current == oldPartition {
		t.Fatal("another member's organization metadata has a stale visibility")
	}
	var stalePosition, stalePartition string
	err = f.pool.Raw().QueryRow(f.ctx, privacyVisibilityPartitionSQL, tenant, "second", strconv.FormatUint(before, 10)).Scan(&stalePosition, &stalePartition)
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("current metadata was stamped as an earlier partition", err)
	}
	if _, err := f.service.Execute(f.ctx, prepared); err != nil {
		t.Fatal("native replay failed", err)
	}
	replayed, replayedPartition := privacyVisibilityPartition(t, f, tenant, "second")
	if replayed != after || replayedPartition != current {
		t.Fatal("native command replay advanced visibility")
	}
	f.create(t, "org-test-scope")
	foreignPosition, foreignPartition := privacyVisibilityPartition(t, f, tenant, "second")
	if foreignPosition != after || foreignPartition != current {
		t.Fatal("foreign tenant changed the selected tenant's visibility")
	}
	request := metadataRequest(t, f, tenant, "owner", 3)
	request.Name, request.Slug = "Rollback metadata", "rollback-metadata"
	failed, err := f.service.PrepareUpdate(f.ctx, request, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.privacy_visibility_fail_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic lifecycle failure'; END $$; CREATE TRIGGER privacy_visibility_fail_lifecycle BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION public.privacy_visibility_fail_lifecycle()`); err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, failed); err == nil || result.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("native lifecycle failure committed metadata or visibility", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER privacy_visibility_fail_lifecycle ON public.identity_outbox_bindings; DROP FUNCTION public.privacy_visibility_fail_lifecycle()`); err != nil {
		t.Fatal(err)
	}
	rolledBack, rolledBackPartition := privacyVisibilityPartition(t, f, tenant, "second")
	if rolledBack != after || rolledBackPartition != current {
		t.Fatal("native coordinator rollback retained a separate visibility advancement")
	}
	for _, sql := range []string{`UPDATE organization.organizations SET version=version+1 WHERE tenant_id=$1`, `UPDATE organization.memberships SET authorization_version=authorization_version+1 WHERE tenant_id=$1`} {
		if _, err := f.pool.Raw().Exec(f.ctx, sql, tenant); err != nil {
			t.Fatal(err)
		}
	}
	policyOnly, policyPartition := privacyVisibilityPartition(t, f, tenant, "second")
	if policyOnly != after || policyPartition != current {
		t.Fatal("nonportable policy authority was copied into export visibility")
	}
}

func TestPrivacyExportVisibilityNativeLifecycle(t *testing.T) {
	f := newOwnerFixture(t, true)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	f.add(t, tenant, "member", organization.RoleMember, 1)
	installPrivacyVisibility(t, f.orgFixture)
	previous, _ := privacyVisibilityPartition(t, f.orgFixture, tenant, transferUser("member"))
	for _, operation := range []organization.Operation{organization.Archive, organization.Restore} {
		commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, operation), nil)
		current, partition := privacyVisibilityPartition(t, f.orgFixture, tenant, transferUser("member"))
		state := "archived"
		if operation == organization.Restore {
			state = "active"
		}
		if current <= previous || !strings.Contains(partition, `"`+state+`"`) {
			t.Fatal("native archive/restore did not advance retained member visibility", partition)
		}
		previous = current
	}
}

func TestPrivacyExportVisibilityInstallation(t *testing.T) {
	f := newOrgFixture(t)
	f.create(t, "org-test-basic")
	steps, err := (organizationpg.PrivacyExportVisibilityMigrationSource{Version: 12000}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	blocker, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(f.ctx)
	if _, err := blocker.Exec(f.ctx, `SELECT tenant_id FROM organization.tenant_locks FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	blocked, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Rollback(f.ctx)
	_, err = blocked.Exec(f.ctx, steps[0].UpSQL())
	var lock *pgconn.PgError
	if !errors.As(err, &lock) || lock.Code != "55P03" {
		t.Fatal("installation did not fail within its native lock budget", err)
	}
	if err := blocked.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	var partial bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('organization.privacy_export_visibility_installation') IS NOT NULL OR EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='organization.tenant_locks'::regclass AND attname='privacy_export_visibility')`).Scan(&partial); err != nil || partial {
		t.Fatal("failed installation left qualified partial state", err)
	}
	installPrivacyVisibility(t, f)
	baseline, partition := privacyVisibilityPartition(t, f, "org-test-basic", "owner")
	if baseline != 1 || partition == "[]" {
		t.Fatal("existing committed native data did not receive its installed baseline")
	}
	absent, empty := privacyVisibilityPartition(t, f, "never-written-tenant", "owner")
	if absent != baseline || empty != "[]" {
		t.Fatal("verified never-written tenant lacked the stored baseline")
	}
	f.create(t, "org-test-scope")
	first, _ := privacyVisibilityPartition(t, f, "org-test-scope", "owner")
	if first <= baseline {
		t.Fatal("new native tenant did not advance beyond the installed baseline")
	}
	var missingDefault, invoker, exactSearchPath bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT atthasmissing AND atttypid='bigint'::regtype FROM pg_attribute WHERE attrelid='organization.tenant_locks'::regclass AND attname='privacy_export_visibility'),bool_and(NOT prosecdef),bool_and(proconfig=ARRAY['search_path=pg_catalog']) FROM pg_proc WHERE pronamespace='organization'::regnamespace AND proname IN ('guard_privacy_export_visibility_installation','guard_privacy_export_visibility','advance_privacy_export_visibility')`).Scan(&missingDefault, &invoker, &exactSearchPath); err != nil || !missingDefault || !invoker || !exactSearchPath {
		t.Fatal("visibility install rewrote the native table or widened execution privileges", err)
	}
	for _, sql := range []string{
		`UPDATE organization.tenant_locks SET privacy_export_visibility=privacy_export_visibility+1 WHERE tenant_id='org-test-basic'`,
		`DELETE FROM organization.tenant_locks WHERE tenant_id='org-test-basic'`,
		`UPDATE organization.privacy_export_visibility_installation SET baseline=1`,
		`DELETE FROM organization.privacy_export_visibility_installation`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, sql); err == nil {
			t.Fatal("independent visibility mutation committed")
		}
	}
	unchanged, unchangedPartition := privacyVisibilityPartition(t, f, "org-test-basic", "owner")
	if unchanged != baseline || unchangedPartition != partition {
		t.Fatal("rejected independent counter write changed the cut")
	}
}

func TestPrivacyExportVisibilityUntrackedExistingTenant(t *testing.T) {
	f := newOrgFixture(t)
	f.create(t, "org-test-basic")
	if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM organization.tenant_locks WHERE tenant_id='org-test-basic'`); err != nil {
		t.Fatal(err)
	}
	steps, err := (organizationpg.PrivacyExportVisibilityMigrationSource{Version: 12000}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	_, err = tx.Exec(f.ctx, steps[0].UpSQL())
	var untracked *pgconn.PgError
	if !errors.As(err, &untracked) || untracked.Code != "23514" {
		t.Fatal("untracked imported native data was silently qualified", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	var marker bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('organization.privacy_export_visibility_installation') IS NOT NULL`).Scan(&marker); err != nil || marker {
		t.Fatal("unqualified installation retained its marker", err)
	}
}

// These two storage transactions deliberately use the native writer's tenant
// then organization row order. The service tests above establish that actual
// native commands reach the same trigger; this isolates commit-order visibility.
func TestPrivacyExportVisibilityTwoWritersAndRollback(t *testing.T) {
	f := newOrgFixture(t, organizationpg.PrivacyExportVisibilityMigrationSource{Version: 301})
	const tenant = "org-test-basic"
	f.create(t, tenant)
	before, original := privacyVisibilityPartition(t, f, tenant, "owner")
	first, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Rollback(f.ctx)
	var firstPID, secondPID int32
	if err := first.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&firstPID); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Exec(f.ctx, `SELECT tenant_id FROM organization.tenant_locks WHERE tenant_id=$1 FOR UPDATE`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Exec(f.ctx, `UPDATE organization.organizations SET name='First committed',version=version+1 WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal(err)
	}
	second, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Rollback(f.ctx)
	if err := second.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&secondPID); err != nil {
		t.Fatal(err)
	}
	locked := make(chan error, 1)
	lockCtx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	go func() {
		_, err := second.Exec(lockCtx, `SELECT tenant_id FROM organization.tenant_locks WHERE tenant_id=$1 FOR UPDATE`, tenant)
		locked <- err
	}()
	// Retain the goroutine until the exact owned wait completes on every path.
	defer func() {
		cancel()
		if locked != nil {
			<-locked
		}
	}()
	waitCtx, stop := context.WithTimeout(f.ctx, time.Second)
	defer stop()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := f.pool.Raw().QueryRow(waitCtx, `SELECT $1::integer=ANY(pg_blocking_pids($2::integer))`, firstPID, secondPID).Scan(&blocked); err != nil {
			t.Fatal("second writer did not reach the native serialization wait", err)
		}
		if blocked {
			break
		}
		select {
		case <-waitCtx.Done():
			t.Fatal("native tenant serialization was not observed")
		case <-ticker.C:
		}
	}
	hidden, hiddenPartition := privacyVisibilityPartition(t, f, tenant, "owner")
	if hidden != before || hiddenPartition != original {
		t.Fatal("uncommitted data or its visibility escaped")
	}
	if err := first.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-locked; err != nil {
		t.Fatal("second native writer did not resume", err)
	}
	locked = nil
	firstVisible, firstPartition := privacyVisibilityPartition(t, f, tenant, "owner")
	if firstVisible != before+1 || !strings.Contains(firstPartition, "First committed") {
		t.Fatal("first commit did not atomically publish its exact frontier")
	}
	if _, err := second.Exec(f.ctx, `UPDATE organization.organizations SET name='Second committed',version=version+1 WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal(err)
	}
	stillFirst, stillFirstPartition := privacyVisibilityPartition(t, f, tenant, "owner")
	if stillFirst != firstVisible || stillFirstPartition != firstPartition {
		t.Fatal("second uncommitted frontier overtook the first commit")
	}
	if err := second.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	secondVisible, secondPartition := privacyVisibilityPartition(t, f, tenant, "owner")
	if secondVisible != firstVisible+1 || !strings.Contains(secondPartition, "Second committed") {
		t.Fatal("two native writers inverted committed visibility")
	}
	rollback, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback.Rollback(f.ctx)
	if _, err := rollback.Exec(f.ctx, `SELECT tenant_id FROM organization.tenant_locks WHERE tenant_id=$1 FOR UPDATE`, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := rollback.Exec(f.ctx, `UPDATE organization.organizations SET name='Rolled back',version=version+1 WHERE tenant_id=$1`, tenant); err != nil {
		t.Fatal(err)
	}
	if err := rollback.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	rolledBack, rolledBackPartition := privacyVisibilityPartition(t, f, tenant, "owner")
	if rolledBack != secondVisible || rolledBackPartition != secondPartition {
		t.Fatal("rollback committed a separate visibility advancement")
	}
}
