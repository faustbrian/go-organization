package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// TeamFieldsMigrationSource is an empty-table forward expansion.
// Allocate Version after the installed history and apply before configuring
// team fields. Legacy code/teams remain untouched; no backfill or destructive
// Down is provided. Existing referenced-table lock waits are capped at two seconds.
type TeamFieldsMigrationSource struct{ Version migrations.Version }

func (s TeamFieldsMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, err := migrations.NewMigration(s.Version, "organization_team_typed_fields", migrations.TransactionModeDefault, teamFieldsSchemaSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{m}, nil
}

const teamFieldsSchemaSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL statement_timeout='5s';
CREATE TABLE organization.team_field_profiles(
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 team_id identity.directory_id NOT NULL,
 schema_id text NOT NULL CHECK(octet_length(schema_id) BETWEEN 1 AND 128),
 schema_version bigint NOT NULL CHECK(schema_version BETWEEN 1 AND 4294967295),
 fingerprint bytea NOT NULL CHECK(octet_length(fingerprint)=32),
 PRIMARY KEY(tenant_id,organization_id,team_id),
 FOREIGN KEY(tenant_id,organization_id,team_id) REFERENCES organization.teams(tenant_id,organization_id,team_id) ON DELETE CASCADE
);
CREATE TABLE organization.team_field_values(
 tenant_id identity.directory_id NOT NULL,
 organization_id identity.directory_id NOT NULL,
 team_id identity.directory_id NOT NULL,
 ordinal smallint NOT NULL CHECK(ordinal BETWEEN 1 AND 16),
 field_name text NOT NULL CHECK(field_name ~ '^[a-z][a-z0-9_]{0,63}$'),
 kind text NOT NULL CHECK(kind IN('string','bool','int64')),
 text_value text,
 int_value bigint,
 bool_value boolean,
 CHECK((kind='string' AND text_value IS NOT NULL AND octet_length(text_value)<=4096 AND int_value IS NULL AND bool_value IS NULL)
 OR (kind='int64' AND text_value IS NULL AND int_value IS NOT NULL AND bool_value IS NULL)
 OR (kind='bool' AND text_value IS NULL AND int_value IS NULL AND bool_value IS NOT NULL)),
 PRIMARY KEY(tenant_id,organization_id,team_id,field_name),
 UNIQUE(tenant_id,organization_id,team_id,ordinal),
 FOREIGN KEY(tenant_id,organization_id,team_id) REFERENCES organization.team_field_profiles(tenant_id,organization_id,team_id) ON DELETE CASCADE
);`
