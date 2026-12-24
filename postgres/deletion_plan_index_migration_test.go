package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

func TestDeletionPlanIndexMigrationIsAdditiveGuardedAndOrderIndependent(t *testing.T) {
	history, err := (DeletionPlanIndexMigrationSource{Version: 350, LookupVersion: 351}).Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("deletion plan index schema unavailable", err)
	}
	sql := history[0].UpSQL()
	// The table and its guards arrive in the introducing step together.
	for _, marker := range []string{"SET LOCAL lock_timeout='2s'", "CREATE TABLE organization.deletion_plans", "PRIMARY KEY(tenant_id,organization_id,cascade_id,generation)", "UNIQUE(tenant_id,cascade_id,generation)", "REFERENCES organization.organizations", "octet_length(plan_digest)=32", "BEFORE INSERT OR UPDATE OR DELETE", "BEFORE TRUNCATE", "append-only"} {
		if !strings.Contains(sql, marker) {
			t.Fatal("missing deletion plan index guard", marker)
		}
	}
	if strings.Contains(sql, "ALTER TABLE") || strings.Contains(sql, "UPDATE organization.") || strings.Contains(sql, "deletion_cascades") || strings.Contains(sql, "deletion_legal_hold") {
		t.Fatal("the deletion plan index migration depends on or touches another table")
	}
	// The lookup index is built alone, concurrently and outside a transaction.
	lookup := history[1]
	if lookup.Version() != 351 || lookup.TransactionMode() != migrations.TransactionModeNone || strings.Count(lookup.UpSQL(), ";") != 1 || !strings.Contains(lookup.UpSQL(), "CREATE UNIQUE INDEX CONCURRENTLY organization_deletion_plan_lookup") || !strings.Contains(lookup.UpSQL(), "(tenant_id,organization_id,organization_version,plan_digest)") {
		t.Fatal("the lookup index step is not one concurrent unique build")
	}
	// The checksums depend on nothing but the fixed SQL: every apply order
	// and version selection yields the same bodies.
	other, err := (DeletionPlanIndexMigrationSource{Version: 9, LookupVersion: 10}).Load(t.Context())
	if err != nil || other[0].UpSQL() != sql || other[0].Name() != history[0].Name() || other[1].UpSQL() != lookup.UpSQL() {
		t.Fatal("deletion plan index body varies with selection", err)
	}
	for _, invalid := range []DeletionPlanIndexMigrationSource{{}, {Version: 350}, {Version: 351, LookupVersion: 350}, {Version: 350, LookupVersion: 350}} {
		if _, err := invalid.Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("invalid versions accepted", invalid, err)
		}
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (DeletionPlanIndexMigrationSource{Version: 350, LookupVersion: 351}).Load(stopped); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration source proceeded", err)
	}
}

func TestDeletionPlanIndexTransactionalVariantKeepsTheTableAndIndex(t *testing.T) {
	concurrent, err := (DeletionPlanIndexMigrationSource{Version: 350, LookupVersion: 351}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	steps, err := (DeletionPlanIndexTransactionalMigrationSource{Version: 350, LookupVersion: 351}).Load(t.Context())
	if err != nil || len(steps) != 2 {
		t.Fatal("transactional deletion plan index unavailable", err)
	}
	lookup := steps[1]
	if steps[0].UpSQL() != concurrent[0].UpSQL() || steps[0].Name() != concurrent[0].Name() || lookup.Version() != 351 || lookup.TransactionMode() != migrations.TransactionModeDefault || lookup.Name() != "organization_deletion_plan_lookup_transactional" || strings.Contains(lookup.UpSQL(), "CONCURRENTLY") || lookup.UpSQL() != strings.Replace(concurrent[1].UpSQL(), "CONCURRENTLY ", "", 1) {
		t.Fatal("the transactional variant changed the table or the index")
	}
	if _, err := (DeletionPlanIndexTransactionalMigrationSource{Version: 351, LookupVersion: 350}).Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("invalid versions accepted", err)
	}
}
