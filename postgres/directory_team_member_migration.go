package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// DirectoryTeamMemberMigrationSource adds empty optional last-member-write
// provenance after DirectoryTeamGrantMigrationSource. Apply before enabling the
// new writer or inventory; old APIs need no migration and no rows are backfilled.
// Reverting callers preserves storage without a destructive Down migration.
type DirectoryTeamMemberMigrationSource struct{ Version migrations.Version }

func (s DirectoryTeamMemberMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "organization_directory_team_member_sources", migrations.TransactionModeDefault, directoryTeamMemberSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

// Only the new empty table is indexed. The parent FK takes a bounded metadata
// lock and scans no installed rows; timeout rolls the complete migration back.
const directoryTeamMemberSQL = `SET LOCAL lock_timeout = '2s';
CREATE TABLE organization.directory_team_member_sources (
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 provider_id identity.directory_id NOT NULL,
 connection_id identity.directory_id NOT NULL,
 group_id identity.directory_id NOT NULL,
 team_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 member_resource_id identity.directory_id NOT NULL,
 grant_version identity.version NOT NULL,
 organization_member_version identity.version NOT NULL,
 provider_version identity.version NOT NULL,
 mapping_version identity.version NOT NULL,
 connection_version identity.version NOT NULL,
 PRIMARY KEY(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id),
 FOREIGN KEY(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id)
 REFERENCES organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id)
);`
