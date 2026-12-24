package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	organization "github.com/faustbrian/go-organization"
)

func TestDeletionCascadeMigrationIsAdditiveGuardedAndBounded(t *testing.T) {
	history, err := (DeletionCascadeMigrationSource{Version: 340}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("deletion cascade schema unavailable", err)
	}
	sql := history[0].UpSQL()
	for _, marker := range []string{"SET LOCAL lock_timeout='2s'", "CREATE TABLE organization.deletion_cascades", "PRIMARY KEY(tenant_id,organization_id)", "UNIQUE(tenant_id,cascade_id)", "REFERENCES organization.organizations", "status=5", "BEFORE INSERT OR UPDATE OR DELETE", "BEFORE TRUNCATE", "append-only"} {
		if !strings.Contains(sql, marker) {
			t.Fatal("missing deletion cascade guard", marker)
		}
	}
	if strings.Contains(sql, "ALTER TABLE organization.organizations") || strings.Contains(sql, "UPDATE organization.") {
		t.Fatal("the deletion cascade migration touched an existing table")
	}
	for _, invalid := range []DeletionCascadeMigrationSource{{}} {
		if _, err := invalid.Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("invalid version accepted", err)
		}
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (DeletionCascadeMigrationSource{Version: 340}).Load(stopped); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration source proceeded", err)
	}
}
