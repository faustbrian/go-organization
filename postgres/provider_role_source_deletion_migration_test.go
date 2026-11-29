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

func TestProviderRoleSourceDeletionMigrationSource(t *testing.T) {
	for _, source := range []organizationpg.ProviderRoleSourceDeletionMigrationSource{
		{}, {Version: 301}, {Version: 301, ValidationVersion: 301},
		{Version: 302, ValidationVersion: 301},
		{Version: math.MaxInt64, ValidationVersion: math.MaxInt64 + 1},
	} {
		if steps, err := source.Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
			t.Fatalf("invalid migration versions accepted: %+v, %v", source, err)
		}
	}
	source := organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 301, ValidationVersion: 302}
	if _, err := source.Load(nil); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context accepted", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled context accepted", err)
	}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 2 {
		t.Fatal("expand and separately committed validation unavailable", err)
	}
	for i, version := range []migrations.Version{301, 302} {
		if steps[i].Version() != version || steps[i].DownSQL() != "" {
			t.Fatal("migration changed identity or permits destructive rollback")
		}
	}
}
