//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// This is an access-path proving query, not an activated export reader. It
// deliberately retains removed memberships and never infers tenant or subject.
const membershipSubjectPlanSQL = `SELECT organization_id,role,state FROM organization.memberships
WHERE tenant_id=$1 AND user_id=$2 ORDER BY organization_id LIMIT $3::integer`

func seedMembershipSubjectPlanRows(t *testing.T, f *orgFixture) {
	t.Helper()
	for _, statement := range []string{
		`INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
 SELECT tenant,'subject-org-'||lpad(n::text,5,'0'),'subject-org-'||lpad(n::text,5,'0'),'Synthetic subject organization','active',1,1,1
 FROM (VALUES('org-test-basic',12000),('org-test-scope',256)) scopes(tenant,total)
 CROSS JOIN LATERAL generate_series(1,total) n`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
 SELECT tenant_id,organization_id,'owner','owner','active',1,1 FROM organization.organizations`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
 SELECT tenant_id,organization_id,'member',CASE WHEN tenant_id='org-test-scope' THEN 'administrator' ELSE 'member' END,CASE WHEN right(organization_id,1) IN('0','2','4','6','8') THEN 'removed' ELSE 'active' END,1,1
 FROM organization.organizations WHERE tenant_id='org-test-scope' OR organization_id<='subject-org-00320'`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
 SELECT tenant_id,organization_id,'second','administrator',CASE WHEN organization_id='subject-org-00103' THEN 'removed' ELSE 'active' END,1,1
 FROM organization.organizations WHERE tenant_id='org-test-basic' AND organization_id IN('subject-org-00101','subject-org-00102','subject-org-00103')`,
		`ANALYZE organization.memberships`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement); err != nil {
			t.Fatal("populate exact synthetic subject partitions", err)
		}
	}
}

type membershipSubjectPlan struct {
	Plan struct {
		SharedHits  int `json:"Shared Hit Blocks"`
		SharedReads int `json:"Shared Read Blocks"`
	} `json:"Plan"`
	ExecutionTime float64 `json:"Execution Time"`
}

func membershipSubjectPlanEvidence(t *testing.T, f *orgFixture, tenant, subject string, limit int32, candidate bool) (int, [][]string) {
	t.Helper()
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	args := []any{tenant, subject, limit}
	description, err := connection.Conn().Prepare(f.ctx, "", membershipSubjectPlanSQL)
	if err != nil || len(description.ParamOIDs) != len(args) {
		t.Fatal("describe real native membership query bindings", err)
	}
	selected := func() [][]string {
		rows, err := connection.Query(f.ctx, membershipSubjectPlanSQL, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		result := make([][]string, 0)
		for rows.Next() {
			var organization, role, state string
			if err := rows.Scan(&organization, &role, &state); err != nil {
				t.Fatal(err)
			}
			result = append(result, []string{organization, role, state})
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return result
	}
	result := selected()
	var samples [3]time.Duration
	for i := range samples {
		started := time.Now()
		if got := selected(); !reflect.DeepEqual(got, result) {
			t.Fatal("stable subject query changed during serial measurement")
		}
		samples[i] = time.Since(started)
	}
	var wire []byte
	if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+membershipSubjectPlanSQL, args...).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	var plan []membershipSubjectPlan
	if err := json.Unmarshal(wire, &plan); err != nil || len(plan) != 1 {
		t.Fatal("decode native measured plan", err)
	}
	if candidate && !strings.Contains(string(wire), `"Index Name": "organization_membership_subject"`) {
		t.Fatal("normal planner missed complete retained-subject index", string(wire))
	}
	t.Logf("candidate=%v scope=(%s,%s) bindings=(string,string,int32) parameter OIDs=%v limit=%d returned=%d serial warm query+transfer samples=%v server instrumented ms=%f plan=%s", candidate, tenant, subject, description.ParamOIDs, limit, len(result), samples, plan[0].ExecutionTime, wire)
	return plan[0].Plan.SharedHits + plan[0].Plan.SharedReads, result
}

func membershipSubjectMigrationRunner(t *testing.T, f *orgFixture) *migrations.Runner {
	t.Helper()
	steps, err := (organizationpg.MembershipSubjectIndexMigrationSource{Version: 401}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = db.Close() })
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(append(append(migrationList(nil), f.history...), steps...), backend)
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func installMembershipSubjectIndex(t *testing.T, f *orgFixture) {
	t.Helper()
	runner := membershipSubjectMigrationRunner(t, f)
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("apply optional concurrent index through existing migration runner", err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("replay exact installed history", err)
	}
}

func TestMembershipSubjectIndexPopulatedPlansAndScope(t *testing.T) {
	f := newOrgFixture(t)
	seedMembershipSubjectPlanRows(t, f)
	var engine, columns, oldDefinition string
	var total int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
 (SELECT string_agg(column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='organization' AND table_name='memberships'),
 pg_get_indexdef('organization.organization_member_user'::regclass),
 (SELECT count(*) FROM organization.memberships)`).Scan(&engine, &columns, &oldDefinition, &total); err != nil || total != 12835 {
		t.Fatal("unexpected native corpus/schema", total, err)
	}
	t.Logf("isolated %s; native columns=%s; 12835 rows: main tenant 12000 foreign-subject noise, selected dense 320 and sparse 3; foreign tenant 256 owner plus 256 member rows. Dense retained rows alternate active/removed. Fresh statistics, normal planner, warm serial runs, no competing load. Original active-only index=%s", engine, columns, oldDefinition)
	cases := []struct {
		name, tenant, subject string
		limit                 int32
		want                  int
	}{
		{"dense-bounded", "org-test-basic", "member", 256, 256},
		{"sparse-all", "org-test-basic", "second", 256, 3},
		{"missing", "org-test-basic", "outsider", 256, 0},
		{"foreign-tenant", "org-test-scope", "member", 256, 256},
	}
	baseline := make([]int, len(cases))
	results := make([][][]string, len(cases))
	for i, item := range cases {
		baseline[i], results[i] = membershipSubjectPlanEvidence(t, f, item.tenant, item.subject, item.limit, false)
		if len(results[i]) != item.want {
			t.Fatal("baseline subject selection changed", item.name, len(results[i]))
		}
	}
	installMembershipSubjectIndex(t, f)
	var valid, ready, unique bool
	var definition, oldAfter string
	var size, oldSize int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT i.indisvalid,i.indisready,i.indisunique,pg_get_indexdef(i.indexrelid),pg_relation_size(i.indexrelid),
 pg_get_indexdef('organization.organization_member_user'::regclass),pg_relation_size('organization.organization_member_user')
 FROM pg_index i WHERE i.indexrelid='organization.organization_membership_subject'::regclass`).Scan(&valid, &ready, &unique, &definition, &size, &oldAfter, &oldSize); err != nil || !valid || !ready || unique || oldAfter != oldDefinition || !strings.HasSuffix(definition, "USING btree (tenant_id, user_id, organization_id)") {
		t.Fatal("concurrent all-state index invalid or old partial history changed", err, definition)
	}
	for i, item := range cases {
		work, got := membershipSubjectPlanEvidence(t, f, item.tenant, item.subject, item.limit, true)
		if !reflect.DeepEqual(got, results[i]) {
			t.Fatal("index changed exact scoped retained data or ordering", item.name)
		}
		if (item.name == "sparse-all" || item.name == "missing") && work >= baseline[i] {
			t.Fatal("all-state subject index did not reduce sparse/missing examined buffer work", item.name, baseline[i], work)
		}
	}
	if results[0][0][2] != "active" || results[0][1][2] != "removed" || results[1][2][2] != "removed" {
		t.Fatal("retained membership states were filtered away")
	}
	for _, row := range results[0] {
		if row[1] != "member" {
			t.Fatal("dense exact subject mixed same-tenant foreign owner or other-tenant rows")
		}
	}
	for _, row := range results[3] {
		if row[1] != "administrator" {
			t.Fatal("other-tenant exact subject mixed main-tenant rows")
		}
	}
	t.Logf("measured added all-state index=%d bytes; retained active-only index=%d bytes; no INCLUDE or uniqueness/predicate; both coexist. Every membership insert/deletion maintains one additional B-tree. Role/state-only updates add no indexed-column dependency; workload WAL/vacuum and deployed latency are not measured. This proves an optional access path, not immutable export cuts or an activated reader.", size, oldSize)
}

func TestMembershipSubjectIndexConcurrentWriterAndInterruptedRecovery(t *testing.T) {
	f := newOrgFixture(t)
	seedMembershipSubjectPlanRows(t, f)
	steps, err := (organizationpg.MembershipSubjectIndexMigrationSource{Version: 401}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	blocker, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(f.ctx)
	if _, err := blocker.Exec(f.ctx, `UPDATE organization.memberships SET version=version+1 WHERE tenant_id='org-test-basic' AND organization_id='subject-org-00001' AND user_id='owner'`); err != nil {
		t.Fatal(err)
	}
	build, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer build.Release()
	pid := build.Conn().PgConn().PID()
	buildContext, cancelBuild := context.WithCancel(f.ctx)
	finished := make(chan error, 1)
	go func() {
		_, err := build.Exec(buildContext, steps[0].UpSQL())
		finished <- err
	}()
	defer func() {
		cancelBuild()
		if finished != nil {
			select {
			case <-finished:
			case <-time.After(5 * time.Second):
				t.Error("owned concurrent index command did not stop")
			}
		}
	}()
	waitContext, stopWait := context.WithTimeout(f.ctx, 5*time.Second)
	defer stopWait()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := f.pool.Raw().QueryRow(waitContext, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock')
 AND to_regclass('organization.organization_membership_subject') IS NOT NULL`, int32(pid)).Scan(&waiting); err != nil {
			t.Fatal("observe only the owned waiting concurrent build", err)
		}
		if waiting {
			break
		}
		select {
		case err := <-finished:
			finished = nil
			t.Fatal("concurrent build did not wait for original writer", err)
		case <-waitContext.Done():
			t.Fatal("owned build never reached its lock-wait phase")
		case <-ticker.C:
		}
	}
	writerContext, stopWriter := context.WithTimeout(f.ctx, time.Second)
	defer stopWriter()
	if tag, err := f.pool.Raw().Exec(writerContext, `UPDATE organization.memberships SET version=version+1 WHERE tenant_id='org-test-basic' AND organization_id='subject-org-00002' AND user_id='owner'`); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("concurrent index blocked an independent ordinary writer", err)
	}
	cancelBuild()
	if err := <-finished; err == nil {
		t.Fatal("cancelled concurrent build completed unexpectedly")
	}
	finished = nil
	if err := blocker.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	var valid bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT indisvalid FROM pg_index WHERE indexrelid='organization.organization_membership_subject'::regclass`).Scan(&valid); err != nil || valid {
		t.Fatal("cancelled build did not retain the expected invalid index", err)
	}
	_, err = f.pool.Raw().Exec(f.ctx, steps[0].UpSQL())
	if duplicate, ok := errors.AsType[*pgconn.PgError](err); !ok || duplicate.Code != "42P07" {
		t.Fatal("invalid preexisting index was silently adopted", err)
	}
	runner := membershipSubjectMigrationRunner(t, f)
	if _, err := runner.Up(f.ctx); err == nil {
		t.Fatal("native runner silently adopted an invalid preexisting index")
	}
	if _, err := runner.Plan(f.ctx); !errors.Is(err, migrations.ErrDirty) {
		t.Fatal("failed nontransactional runner did not retain dirty history", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP INDEX CONCURRENTLY organization.organization_membership_subject`); err != nil {
		t.Fatal("remove only inspected task-fixture invalid index", err)
	}
	var absent bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('organization.organization_membership_subject') IS NULL`).Scan(&absent); err != nil || !absent {
		t.Fatal("inspected invalid index effects not removed before explicit recovery", err)
	}
	recovery, err := migrations.NewRecovery(steps[0].Version(), steps[0].Checksum(), migrations.RecoveryMarkRolledBack)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Recover(f.ctx, recovery); err != nil {
		t.Fatal("original checksum-bound dirty recovery failed", err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("retry original exact history after physical and ledger recovery", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid='organization.organization_membership_subject'::regclass`).Scan(&valid); err != nil || !valid {
		t.Fatal("recovered exact concurrent index is not valid/ready", err)
	}
}
