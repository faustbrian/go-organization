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

func TestPrivacyExportVisibilityMigrationSource(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		if _, err := (organizationpg.PrivacyExportVisibilityMigrationSource{Version: version}).Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("invalid permanent migration version accepted", err)
		}
	}
	source := organizationpg.PrivacyExportVisibilityMigrationSource{Version: 12000}
	if _, err := source.Load(nil); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil migration context accepted", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration source lost cancellation", err)
	}
	first, err := source.Load(t.Context())
	if err != nil || len(first) != 1 {
		t.Fatal("optional visibility source unavailable", err)
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 1 || again[0].Checksum() != first[0].Checksum() || first[0].Version() != source.Version || first[0].Name() != "organization_privacy_export_visibility" || first[0].TransactionMode() != migrations.TransactionModeDefault || first[0].DownSQL() != "" {
		t.Fatal("visibility source changed its permanent forward-only identity", err)
	}
}
