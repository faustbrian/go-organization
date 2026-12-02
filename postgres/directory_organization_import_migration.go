package postgres

import (
	"context"
	"math"
	"reflect"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// DirectoryOrganizationImportMigrationSource appends empty, opt-in directory
// organization bindings to Base, which must include MigrationSource. Allocate
// Version after every base migration and apply this schema through the existing
// migration Runner before enabling directory organization imports. Existing
// histories and organizations are neither rewritten nor backfilled, and the
// schema grants no import authority or lifecycle transition capability.
//
// Installation briefly locks the referenced organization table under local
// timeouts. Retry an aborted migration before enabling callers. Recovery is
// roll-forward: no destructive Down discards retained source bindings.
type DirectoryOrganizationImportMigrationSource struct {
	Base    migrations.Source
	Version migrations.Version
}

// Load returns detached, deterministic forward-only history without database
// I/O. Nil context/base, empty history and versions outside the signed SQL range
// or not later than every base migration return ErrInvalidInput. Context and
// base-source errors are preserved without returning partial history.
func (s DirectoryOrganizationImportMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || nilDirectoryOrganizationImportSource(s.Base) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, err := s.Base.Load(ctx)
	if err != nil {
		return nil, err
	}
	if len(history) == 0 {
		return nil, organization.ErrInvalidInput
	}
	for _, migration := range history {
		if migration.Version() >= s.Version {
			return nil, organization.ErrInvalidInput
		}
	}
	forward, err := migrations.NewMigration(s.Version, "organization_directory_organization_imports", migrations.TransactionModeDefault, directoryOrganizationImportSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return append(append([]migrations.Migration(nil), history...), forward), nil
}

func nilDirectoryOrganizationImportSource(source migrations.Source) bool {
	if source == nil {
		return true
	}
	value := reflect.ValueOf(source)
	switch value.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return value.IsNil()
	}
	return false
}

// SI-01 retains present (1) and tombstone (2) source bindings independently of
// organization lifecycle state. This empty-table expansion scans no existing
// organizations; the owner FK's lock wait is bounded like directory memberships.
const directoryOrganizationImportSQL = `SET LOCAL lock_timeout = '2s';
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

var _ migrations.Source = DirectoryOrganizationImportMigrationSource{}
