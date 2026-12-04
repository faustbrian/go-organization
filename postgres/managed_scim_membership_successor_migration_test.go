package postgres_test

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestManagedSCIMMembershipSuccessorMigrationForwardExpansion(t *testing.T) {
	for _, version := range []uint64{0, math.MaxUint64} {
		if _, err := (organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: version}).Load(context.Background()); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("invalid migration version accepted", err)
		}
	}
	if _, err := (organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: 309}).Load(nil); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context accepted", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: 309}).Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	steps, err := (organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: 309}).Load(context.Background())
	if err != nil || len(steps) != 1 {
		t.Fatal("load forward expansion", err)
	}
	step := steps[0]
	if step.Version() != 309 || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("expansion is not one forward transactional step")
	}
	for _, required := range []string{"lock_timeout = '2s'", "statement_timeout = '5s'", "DROP CONSTRAINT organization_directory_successor_scope", "identity.sso.directory-sync.apply-user-admission", "identity.sso.directory-sync.apply-user-deprovision", "identity.sso.directory-sync.apply-child", "identity.scim.user-delete", "NOT VALID"} {
		if !strings.Contains(step.UpSQL(), required) {
			t.Fatal("missing compatible bounded expansion", required)
		}
	}
}
