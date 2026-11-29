package postgres_test

import (
	"context"
	"errors"
	"math"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestSSOProviderDirectoryInventoryMigrationSourceRejectsInvalidHistory(t *testing.T) {
	for _, source := range []organizationpg.SSOProviderDirectoryInventoryMigrationSource{
		{},
		{MembershipGuardVersion: 401, TeamGuardVersion: 402, MembershipIndexVersion: 403},
		{MembershipGuardVersion: 0, TeamGuardVersion: 402, MembershipIndexVersion: 403, TeamIndexVersion: 404},
		{MembershipGuardVersion: 402, TeamGuardVersion: 402, MembershipIndexVersion: 403, TeamIndexVersion: 404},
		{MembershipGuardVersion: 401, TeamGuardVersion: 403, MembershipIndexVersion: 403, TeamIndexVersion: 404},
		{MembershipGuardVersion: 401, TeamGuardVersion: 402, MembershipIndexVersion: 404, TeamIndexVersion: 404},
		{MembershipGuardVersion: 402, TeamGuardVersion: 401, MembershipIndexVersion: 403, TeamIndexVersion: 404},
		{MembershipGuardVersion: 401, TeamGuardVersion: 402, MembershipIndexVersion: 403, TeamIndexVersion: math.MaxInt64 + 1},
	} {
		if steps, err := source.Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
			t.Fatalf("invalid ordered migration history accepted: %+v, %v", source, err)
		}
	}
}

func TestSSOProviderDirectoryInventoryMigrationSourcePreservesContextErrors(t *testing.T) {
	source := organizationpg.SSOProviderDirectoryInventoryMigrationSource{MembershipGuardVersion: 401, TeamGuardVersion: 402, MembershipIndexVersion: 403, TeamIndexVersion: 404}
	if steps, err := source.Load(nil); !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
		t.Fatal("nil context accepted", err)
	}
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		ctx := migrationErrorContext{Context: t.Context(), err: cause}
		if steps, err := source.Load(ctx); !errors.Is(err, cause) || len(steps) != 0 {
			t.Fatal("migration source lost context error", err)
		}
		if steps, err := (organizationpg.SSOProviderDirectoryInventoryMigrationSource{}).Load(ctx); !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
			t.Fatal("invalid history must fail before context cancellation", err)
		}
	}
}

func TestSSOProviderDirectoryInventoryMigrationSourceReturnsSeparateOrderedSteps(t *testing.T) {
	source := organizationpg.SSOProviderDirectoryInventoryMigrationSource{MembershipGuardVersion: math.MaxInt64 - 3, TeamGuardVersion: math.MaxInt64 - 2, MembershipIndexVersion: math.MaxInt64 - 1, TeamIndexVersion: math.MaxInt64}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 4 {
		t.Fatal("separate guards and concurrent index builds unavailable", err)
	}
	want := []struct {
		version migrations.Version
		name    string
		mode    migrations.TransactionMode
	}{
		{math.MaxInt64 - 3, "organization_directory_membership_provider_inventory_guard", migrations.TransactionModeDefault},
		{math.MaxInt64 - 2, "organization_directory_team_provider_inventory_guard", migrations.TransactionModeDefault},
		{math.MaxInt64 - 1, "organization_directory_membership_provider_inventory", migrations.TransactionModeNone},
		{math.MaxInt64, "organization_directory_team_provider_inventory", migrations.TransactionModeNone},
	}
	for i, step := range steps {
		if step.Version() != want[i].version || step.Name() != want[i].name || step.TransactionMode() != want[i].mode || step.DownSQL() != "" || step.UpSQL() == "" {
			t.Fatalf("step %d changed forward-only migration identity or transaction boundary", i)
		}
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != len(steps) {
		t.Fatal("repeat load unavailable", err)
	}
	for i := range steps {
		if again[i] != steps[i] {
			t.Fatalf("step %d is not deterministic", i)
		}
	}
	steps[0] = migrations.Migration{}
	unchanged, err := source.Load(t.Context())
	if err != nil || len(unchanged) != len(again) || unchanged[0] != again[0] {
		t.Fatal("mutating a returned slice changed source history", err)
	}
}
