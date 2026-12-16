//go:build integration

package postgres_test

import (
	"strings"
	"testing"
	"time"
)

// Measure only the added owning storage work; this does not claim production
// end-to-end command latency. The reader's all-state index has a separate owner.
func TestPrivacyExportVisibilityBoundedWriterCost(t *testing.T) {
	f := newOrgFixture(t)
	f.create(t, "org-test-basic")
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.tenant_locks(tenant_id) SELECT 'visibility-noise-'||n::text FROM generate_series(1,10000) n`); err != nil {
		t.Fatal(err)
	}
	measure := func(label string) {
		t.Helper()
		for sample := range 5 {
			tx, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(f.ctx, `SELECT tenant_id FROM organization.tenant_locks WHERE tenant_id=$1 FOR UPDATE`, "org-test-basic"); err != nil {
				_ = tx.Rollback(f.ctx)
				t.Fatal(err)
			}
			started := time.Now()
			rows, err := tx.Query(f.ctx, `EXPLAIN (ANALYZE,BUFFERS,WAL) UPDATE organization.organizations SET name=$3,slug=$4,version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, "org-test-basic", string(metadataOrganization), "Measured metadata", "measured")
			if err != nil {
				_ = tx.Rollback(f.ctx)
				t.Fatal(err)
			}
			var plan strings.Builder
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					rows.Close()
					_ = tx.Rollback(f.ctx)
					t.Fatal(err)
				}
				plan.WriteString(line)
				plan.WriteByte('\n')
			}
			err = rows.Err()
			rows.Close()
			elapsed := time.Since(started)
			if rollbackErr := tx.Rollback(f.ctx); err != nil || rollbackErr != nil {
				t.Fatal("measurement did not retain its bounded rollback", err, rollbackErr)
			}
			t.Logf("%s sample=%d bindings=(string,string,string,string) warm rollback client=%s\n%s", label, sample, elapsed, plan.String())
		}
	}
	measure("baseline")
	installPrivacyVisibility(t, f)
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE organization.tenant_locks`); err != nil {
		t.Fatal(err)
	}
	measure("visibility")
	rows, err := f.pool.Raw().Query(f.ctx, `EXPLAIN (ANALYZE,BUFFERS) SELECT tenant_id FROM organization.tenant_locks WHERE tenant_id=$1 FOR UPDATE NOWAIT`, "org-test-basic")
	if err != nil {
		t.Fatal(err)
	}
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		plan.WriteString(line)
		plan.WriteByte('\n')
	}
	err = rows.Err()
	rows.Close()
	if err != nil || !strings.Contains(plan.String(), "tenant_locks_pkey") {
		t.Fatal("visibility synchronization did not use the bounded native tenant key", err, plan.String())
	}
	var engine string
	if err := f.pool.Raw().QueryRow(f.ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL=%s; corpus=10001 native tenant locks/1 organization; typed tenant binding=string\n%s", engine, plan.String())
}
