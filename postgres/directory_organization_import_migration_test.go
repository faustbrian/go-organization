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

func TestDirectoryOrganizationImportMigrationSourcePreservesInstalledHistory(t *testing.T) {
	installed, err := (organizationpg.MigrationSource{Version: 10}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	membership, err := (organizationpg.DirectoryMembershipMigrationSource{Version: 11}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	installed = append(installed, membership...)
	source := organizationpg.DirectoryOrganizationImportMigrationSource{
		Base: directoryOrganizationImportTestSource(func(context.Context) ([]migrations.Migration, error) {
			return installed, nil
		}),
		Version: 12,
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(installed)+1 {
		t.Fatalf("append import migration: got %d migrations, error %v", len(history), err)
	}
	for i, previous := range installed {
		if history[i] != previous {
			t.Fatalf("installed migration %d changed", i)
		}
	}
	next := history[len(installed)]
	if next.Version() != 12 || next.Name() != "organization_directory_organization_imports" {
		t.Fatal("import migration did not preserve its allocated identity")
	}
	if next.TransactionMode() != migrations.TransactionModeDefault || next.DownSQL() != "" {
		t.Fatal("import migration must be transactional and forward-only")
	}
	const expectedSQL = `SET LOCAL lock_timeout = '2s';
SET LOCAL statement_timeout = '5s';
CREATE TABLE organization.directory_organization_imports (
 tenant_id identity.directory_id NOT NULL,
 source_id identity.directory_id NOT NULL,
 external_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 source_version identity.version NOT NULL,
 source_state smallint NOT NULL CHECK (source_state IN (1,2)),
 PRIMARY KEY(tenant_id,source_id,external_id),
 UNIQUE(tenant_id,organization_id),
 FOREIGN KEY(tenant_id,organization_id) REFERENCES organization.organizations(tenant_id,organization_id)
);
`
	if next.UpSQL() != expectedSQL {
		t.Fatal("import migration returned a different schema")
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != len(history) {
		t.Fatal("repeat load unavailable", err)
	}
	for i := range history {
		if again[i] != history[i] {
			t.Fatalf("migration %d is not deterministic", i)
		}
	}
}

func TestDirectoryOrganizationImportMigrationSourceRejectsInvalidComposition(t *testing.T) {
	var nilBase directoryOrganizationImportTestSource
	emptyBase := directoryOrganizationImportTestSource(func(context.Context) ([]migrations.Migration, error) {
		return nil, nil
	})
	base := organizationpg.MigrationSource{Version: 10}
	for _, test := range []struct {
		name   string
		source organizationpg.DirectoryOrganizationImportMigrationSource
	}{
		{"missing base", organizationpg.DirectoryOrganizationImportMigrationSource{Version: 11}},
		{"typed nil base", organizationpg.DirectoryOrganizationImportMigrationSource{Base: nilBase, Version: 11}},
		{"empty history", organizationpg.DirectoryOrganizationImportMigrationSource{Base: emptyBase, Version: 11}},
		{"zero version", organizationpg.DirectoryOrganizationImportMigrationSource{Base: base}},
		{"existing version", organizationpg.DirectoryOrganizationImportMigrationSource{Base: base, Version: 10}},
		{"earlier version", organizationpg.DirectoryOrganizationImportMigrationSource{Base: base, Version: 9}},
		{"version exceeds SQL range", organizationpg.DirectoryOrganizationImportMigrationSource{Base: base, Version: migrations.Version(math.MaxInt64) + 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if history, err := test.source.Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) || history != nil {
				t.Fatalf("invalid composition returned history %v and error %v", history, err)
			}
		})
	}
}

func TestDirectoryOrganizationImportMigrationSourcePreservesErrorsAndCancellation(t *testing.T) {
	source := organizationpg.DirectoryOrganizationImportMigrationSource{Base: organizationpg.MigrationSource{Version: 10}, Version: 11}
	if history, err := source.Load(nil); !errors.Is(err, organization.ErrInvalidInput) || history != nil {
		t.Fatal("nil context returned migration history", err)
	}
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		ctx := migrationErrorContext{Context: t.Context(), err: cause}
		if history, err := source.Load(ctx); !errors.Is(err, cause) || history != nil {
			t.Fatal("context error lost or partial history returned", err)
		}
		if history, err := (organizationpg.DirectoryOrganizationImportMigrationSource{}).Load(ctx); !errors.Is(err, organization.ErrInvalidInput) || history != nil {
			t.Fatal("invalid composition must fail before context cancellation", err)
		}
	}
	baseFailure := errors.New("base migration source failed")
	source.Base = directoryOrganizationImportTestSource(func(context.Context) ([]migrations.Migration, error) {
		return []migrations.Migration{{}}, baseFailure
	})
	if history, err := source.Load(t.Context()); !errors.Is(err, baseFailure) || history != nil {
		t.Fatal("base failure lost or partial history returned", err)
	}
}

func TestDirectoryOrganizationImportMigrationSourceOwnsReturnedHistory(t *testing.T) {
	installed, err := (organizationpg.MigrationSource{Version: 10}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	original := installed[0]
	backing := make([]migrations.Migration, 2)
	backing[0] = original
	source := organizationpg.DirectoryOrganizationImportMigrationSource{
		Base: directoryOrganizationImportTestSource(func(context.Context) ([]migrations.Migration, error) {
			return backing[:1], nil
		}),
		Version: migrations.Version(math.MaxInt64),
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("maximum supported SQL migration version unavailable", err)
	}
	if history[1].Version() != migrations.Version(math.MaxInt64) {
		t.Fatal("maximum supported SQL migration version changed")
	}
	if backing[1] != (migrations.Migration{}) {
		t.Fatal("appending history mutated the base source's retained backing array")
	}
	history[0] = history[1]
	if backing[0] != original {
		t.Fatal("caller mutated the base source's installed history")
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 2 || again[0] != original {
		t.Fatal("caller mutation affected a later load", err)
	}
}

type directoryOrganizationImportTestSource func(context.Context) ([]migrations.Migration, error)

func (s directoryOrganizationImportTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}
