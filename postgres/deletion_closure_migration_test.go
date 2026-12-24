package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func TestDeletionClosureMigrationIsAdditiveGuardedAndOrderIndependent(t *testing.T) {
	history, err := (DeletionClosureMigrationSource{Version: 360}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("deletion closure schema unavailable", err)
	}
	sql := history[0].UpSQL()
	// Both tables and every guard arrive in the introducing step together.
	for _, marker := range []string{"SET LOCAL lock_timeout='2s'", "CREATE TABLE organization.deletion_acknowledgements", "CREATE TABLE organization.deletion_closures", "REFERENCES organization.deletion_cascades(tenant_id,cascade_id)", "status IN(6,7,8)", "organization_deletion_acknowledgement_truncate_guard", "organization_deletion_closure_truncate_guard", "BEFORE INSERT OR UPDATE OR DELETE ON organization.organizations", "a deleted organization is final", "organization_deletion_acknowledgement_closed", "FOR SHARE", "deletion_legal_hold IS DISTINCT FROM false"} {
		if !strings.Contains(sql, marker) {
			t.Fatal("missing deletion closure guard", marker)
		}
	}
	if strings.Contains(sql, "ALTER TABLE") || strings.Contains(sql, "UPDATE organization.") {
		t.Fatal("the deletion closure migration rewrote an existing table")
	}
	other, err := (DeletionClosureMigrationSource{Version: 9}).Load(t.Context())
	if err != nil || other[0].UpSQL() != sql || other[0].Name() != history[0].Name() {
		t.Fatal("deletion closure body varies with selection", err)
	}
	if _, err := (DeletionClosureMigrationSource{}).Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("invalid version accepted", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (DeletionClosureMigrationSource{Version: 360}).Load(stopped); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration source proceeded", err)
	}
}

func TestDeletionClosureIsTheKernelRegisteredRecordOperation(t *testing.T) {
	want := kernel.OrganizationDeletionCloseRegistration()
	if organization.DeletionClose.Descriptor() != want.Operation || (&Contributor{}).Descriptor() != want.Contributor {
		t.Fatal("the closure operation drifted from its kernel record registration")
	}
}
