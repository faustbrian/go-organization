package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	organization "github.com/faustbrian/go-organization"
)

func TestDeletionPlanIndexMigrationIsAdditiveGuardedAndOrderIndependent(t *testing.T) {
	history, err := (DeletionPlanIndexMigrationSource{Version: 350}).Load(t.Context())
	if err != nil || len(history) != 1 {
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
	// The checksum depends on nothing but the fixed SQL: every apply order
	// and version selection yields the same body.
	other, err := (DeletionPlanIndexMigrationSource{Version: 9}).Load(t.Context())
	if err != nil || other[0].UpSQL() != sql || other[0].Name() != history[0].Name() {
		t.Fatal("deletion plan index body varies with selection", err)
	}
	if _, err := (DeletionPlanIndexMigrationSource{}).Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("invalid version accepted", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (DeletionPlanIndexMigrationSource{Version: 350}).Load(stopped); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration source proceeded", err)
	}
}
