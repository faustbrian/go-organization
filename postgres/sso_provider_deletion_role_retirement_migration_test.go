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

func TestSSOProviderDeletionRoleRetirementMigrationSource(t *testing.T) {
	for _, source := range []organizationpg.SSOProviderDeletionRoleRetirementMigrationSource{
		{}, {Version: 310}, {Version: 310, ValidationVersion: 310, IndexVersion: 312},
		{Version: 310, ValidationVersion: 311, IndexVersion: 311},
		{Version: 310, ValidationVersion: 311, IndexVersion: math.MaxInt64 + 1},
	} {
		if steps, err := source.Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
			t.Fatal("invalid migration identities accepted", err)
		}
	}
	source := organizationpg.SSOProviderDeletionRoleRetirementMigrationSource{Version: 310, ValidationVersion: 311, IndexVersion: 312}
	if _, err := source.Load(nil); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context accepted", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration accepted", err)
	}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 3 {
		t.Fatal("expansion, separate validation and concurrent index unavailable", err)
	}
	for i, version := range []migrations.Version{310, 311, 312} {
		if steps[i].Version() != version || steps[i].DownSQL() != "" {
			t.Fatal("migration lost identity or destroys retained history")
		}
	}
	if steps[2].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("populated grant index must be concurrent")
	}
}
