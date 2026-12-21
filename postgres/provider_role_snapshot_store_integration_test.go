//go:build integration

package postgres_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

type snapshotRoleStore struct {
	ctx     context.Context
	pool    *database.Pool
	db      *sql.DB
	history migrationList
}

func snapshotRoleStoreConfig(dsn, database, directory string) (*pgx.ConnConfig, error) {
	if database == "" {
		database = "identity_test"
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || dsn == "" || cfg.Host != "127.0.0.1" || cfg.Database != database || !filepath.IsAbs(directory) {
		return nil, errors.New("explicit exact-owned loopback store required")
	}
	return cfg, nil
}

func newSnapshotRoleStore(t *testing.T) snapshotRoleStore {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	dsn, directory := os.Getenv("GOLIB_ORGANIZATION_TEST_POSTGRES_DSN"), os.Getenv("GOLIB_ORGANIZATION_TEST_POSTGRES_DATA_DIRECTORY")
	cfg, err := snapshotRoleStoreConfig(dsn, os.Getenv("GOLIB_ORGANIZATION_TEST_POSTGRES_DATABASE"), directory)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := admin.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	var actual string
	if err := admin.QueryRow(ctx, "SHOW data_directory").Scan(&actual); err != nil || actual != directory {
		t.Fatal("not the exact owned cluster", err)
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "role_snapshot_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(bounded, "DROP DATABASE "+quoted); err != nil {
			t.Error(err)
		}
	})
	cfg.Database = name
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = db.Close() })
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 3, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := pool.Close(bounded); err != nil {
			t.Error(err)
		}
	})
	f := snapshotRoleStore{ctx: ctx, pool: pool, db: db}
	for _, source := range []migrations.Source{kernel.MigrationSource{}, organizationpg.MigrationSource{Version: 300}, organizationpg.DynamicRoleMigrationSource{Version: 305}, organizationpg.ProviderRoleGrantMigrationSource{Version: 306}} {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f.history = append(f.history, steps...)
	}
	f.migrate(t, f.history)
	_, err = pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant','owner','active',1),('tenant','member','active',1);
INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES('tenant','org','synthetic','Synthetic','active',11,2,1);
INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES('tenant','org','owner','owner','active',1,1),('tenant','org','member','member','active',3,12);
INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements) VALUES('tenant','org','reader','Reader',1,'active','[]'),('tenant','org','writer','Writer',1,'active','[]');
INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state) VALUES('tenant','org','writer','member',1,3,'active');
INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active) VALUES('tenant','org','legacy',9,5,true),('tenant','org','snapshot',9,5,true);
INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids) VALUES('tenant','org','member','legacy',9,5,3,'2026-01-01 00:00:00+00','2026-01-01 00:00:01+00','{}');`)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f snapshotRoleStore) migrate(t *testing.T, history migrationList) {
	t.Helper()
	backend, err := migrationpg.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func snapshotStoreInput(t *testing.T, provider organization.ID) (organization.ProviderRoleGrantInput, organization.CredentialAuthorityObservation) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	evidence, err := organization.NewOAuth2ProviderRoleSnapshot(organization.OAuth2ProviderRoleSnapshotSpec{EndpointContractID: "selected-role-endpoint-v1", PolicyVersion: 7, SnapshotAt: now.Add(-time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	input := organization.ProviderRoleGrantInput{Scope: organization.ProviderRoleGrantScope{TenantID: "tenant", OrganizationID: "org", UserID: "member", ProviderID: provider}, MemberVersion: 3, MappingVersion: 5, OriginalFlowStartedAt: now.Add(-2 * time.Second), TimeEvidence: evidence, RoleIDs: []organization.ID{"reader"}}
	member := organization.CredentialAuthorityObservation{TenantID: "tenant", OrganizationID: "org", Version: 11, CredentialVersion: 1, Actor: organization.Member{TenantID: "tenant", OrganizationID: "org", UserID: "member", Role: organization.RoleMember, Active: true, Version: 3, AuthorizationVersion: 12}, ReadStartedAt: now, VerifiedAt: now, ValidUntil: now.Add(20 * time.Second)}
	return input, member
}

func snapshotStoreUpdate(t *testing.T, input organization.ProviderRoleGrantInput, member organization.CredentialAuthorityObservation) organizationpg.OAuth2ProviderRoleSnapshotUpdate {
	t.Helper()
	set, err := organization.NewOAuth2ProviderRoleGrantSet(input)
	if err != nil {
		t.Fatal(err)
	}
	update, err := organizationpg.NewOAuth2ProviderRoleSnapshotUpdate(set, member, 9, member.Version+1)
	if err != nil {
		t.Fatal(err)
	}
	return update
}

func TestOAuth2ProviderRoleSnapshotStoreAndLegacyCompatibility(t *testing.T) {
	f := newSnapshotRoleStore(t)
	input, member := snapshotStoreInput(t, "snapshot")
	repo, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	set, _ := organization.NewOAuth2ProviderRoleGrantSet(input)
	if _, err := repo.PrepareOAuth2ProviderRoleSnapshotUpdate(f.ctx, set, member, 9); err == nil {
		t.Fatal("selected snapshot silently used legacy schema")
	}
	steps, err := (organizationpg.ProviderRoleSnapshotMigrationSource{Version: 307, ValidationVersion: 308}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	f.history = append(f.history, steps[0])
	f.migrate(t, f.history)
	var validated bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convalidated FROM pg_constraint WHERE conname='organization_provider_role_evidence_shape'`).Scan(&validated); err != nil || validated {
		t.Fatal("expansion validated under its DDL lock", err)
	}
	f.history = append(f.history, steps[1])
	f.migrate(t, f.history)
	f.migrate(t, f.history)
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT convalidated FROM pg_constraint WHERE conname='organization_provider_role_evidence_shape'`).Scan(&validated); err != nil || !validated {
		t.Fatal("separate snapshot validation did not complete", err)
	}
	var kind string
	var assertion time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT evidence_kind,assertion_issued_at FROM organization.provider_role_grants WHERE provider_id='legacy'`).Scan(&kind, &assertion); err != nil || kind != "issuer-assertion" || !assertion.Equal(time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC)) {
		t.Fatal("populated issuer evidence changed", err)
	}
	update, err := repo.PrepareOAuth2ProviderRoleSnapshotUpdate(f.ctx, set, member, 9)
	if err != nil || update.ExpectedOrganizationVersion() != 12 {
		t.Fatal("selected primary preparation failed", err)
	}
	query, args, err := organizationpg.OAuth2RoleSnapshotStoreStatement(update)
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := f.pool.Raw().Exec(f.ctx, query, args...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("snapshot store write failed", err)
	}
	for _, mutation := range []string{
		`assertion_issued_at=now()`,
		`snapshot_policy_version=NULL`,
		`snapshot_at=snapshot_at+interval '1 microsecond'`,
		`evidence_kind='unknown-profile'`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_grants SET `+mutation+` WHERE provider_id='snapshot'`)
		violation, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || violation.Code != "23514" || violation.ConstraintName != "organization_provider_role_evidence_shape" {
			t.Fatal("snapshot evidence shape was not enforced by its exact constraint", err)
		}
	}
	rows, err := f.pool.Raw().Query(f.ctx, organizationpg.OAuth2RoleSnapshotReadStatement(), "tenant", "org", "member", "snapshot")
	stored, generation, exists, err := organizationpg.DecodeOAuth2RoleSnapshotRows(rows, err, input.Scope)
	got, _ := stored.Value()
	if err != nil || !exists || generation != 9 || !reflect.DeepEqual(got, input) {
		t.Fatal("stored snapshot lost exact kind/contract/policy/time", err)
	}
	legacy := input
	legacy.TimeEvidence = nil
	legacy.AssertedAt = time.Now().UTC().Truncate(time.Second)
	legacy.OriginalFlowStartedAt = legacy.OriginalFlowStartedAt.Add(time.Second)
	issuer, err := organization.NewProviderRoleGrantSet(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.PrepareProviderRoleGrantUpdate(f.ctx, issuer, member, 9); err == nil {
		t.Fatal("legacy issuer decoder interpreted a snapshot row")
	}
	old, err := organizationpg.NewProviderRoleGrantUpdate(issuer, member, 9, 12)
	if err != nil {
		t.Fatal(err)
	}
	oldSQL, oldArgs, err := organizationpg.IssuerRoleGrantStoreStatement(old)
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := f.pool.Raw().Exec(f.ctx, oldSQL, oldArgs...); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("legacy issuer updater replaced snapshot evidence", err)
	}
	legacyControl := legacy
	legacyControl.Scope.ProviderID, legacyControl.RoleIDs = "legacy", []organization.ID{}
	legacyControl.AssertedAt = legacyControl.AssertedAt.Add(time.Microsecond)
	legacyControlSet, err := organization.NewProviderRoleGrantSet(legacyControl)
	if err != nil {
		t.Fatal(err)
	}
	oldControl, err := repo.PrepareProviderRoleGrantUpdate(f.ctx, legacyControlSet, member, 9)
	if err != nil || oldControl.ExpectedOrganizationVersion() != 11 {
		t.Fatal("expanded schema broke issuer-only preparation", err)
	}
	controlSQL, controlArgs, err := organizationpg.IssuerRoleGrantStoreStatement(oldControl)
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := f.pool.Raw().Exec(f.ctx, controlSQL, controlArgs...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expanded schema broke issuer-only persistence", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT assertion_issued_at FROM organization.provider_role_grants WHERE provider_id='legacy'`).Scan(&assertion); err != nil || !assertion.Equal(legacyControl.AssertedAt) {
		t.Fatal("expanded schema changed legacy issuer microsecond precision", err)
	}
	for _, test := range []struct {
		name string
		edit func(*organization.ProviderRoleGrantInput)
	}{
		{"same flow", func(*organization.ProviderRoleGrantInput) {}},
		{"older snapshot", func(x *organization.ProviderRoleGrantInput) {
			x.OriginalFlowStartedAt = x.OriginalFlowStartedAt.Add(time.Microsecond)
			v, _ := x.TimeEvidence.(organization.OAuth2ProviderRoleSnapshot).Value()
			v.SnapshotAt = v.SnapshotAt.Add(-time.Second)
			x.TimeEvidence, _ = organization.NewOAuth2ProviderRoleSnapshot(v)
		}},
		{"contract switch", func(x *organization.ProviderRoleGrantInput) {
			x.OriginalFlowStartedAt = x.OriginalFlowStartedAt.Add(time.Microsecond)
			v, _ := x.TimeEvidence.(organization.OAuth2ProviderRoleSnapshot).Value()
			v.EndpointContractID = "different-contract"
			x.TimeEvidence, _ = organization.NewOAuth2ProviderRoleSnapshot(v)
		}},
		{"policy regression", func(x *organization.ProviderRoleGrantInput) {
			x.OriginalFlowStartedAt = x.OriginalFlowStartedAt.Add(time.Microsecond)
			v, _ := x.TimeEvidence.(organization.OAuth2ProviderRoleSnapshot).Value()
			v.PolicyVersion--
			x.TimeEvidence, _ = organization.NewOAuth2ProviderRoleSnapshot(v)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			next := input
			test.edit(&next)
			sql, args, err := organizationpg.OAuth2RoleSnapshotStoreStatement(snapshotStoreUpdate(t, next, member))
			if err != nil {
				t.Fatal(err)
			}
			if tag, err := f.pool.Raw().Exec(f.ctx, sql, args...); err != nil || tag.RowsAffected() != 0 {
				t.Fatal("snapshot store accepted unordered replacement", err)
			}
		})
	}
	legacyInput := input
	legacyInput.Scope.ProviderID = "legacy"
	selected, _ := organization.NewOAuth2ProviderRoleGrantSet(legacyInput)
	if _, err := repo.PrepareOAuth2ProviderRoleSnapshotUpdate(f.ctx, selected, member, 9); err == nil {
		t.Fatal("snapshot decoder accepted issuer evidence")
	}
	badSQL, badArgs, err := organizationpg.OAuth2RoleSnapshotStoreStatement(snapshotStoreUpdate(t, legacyInput, member))
	if err != nil {
		t.Fatal(err)
	}
	if tag, err := f.pool.Raw().Exec(f.ctx, badSQL, badArgs...); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("snapshot writer replaced issuer evidence", err)
	}
	checkRoles := func(want int) {
		t.Helper()
		rows, err := f.pool.Raw().Query(f.ctx, organizationpg.SharedProviderPermissionStatement(), "tenant", "org", "", int32(10), "member", "11", "3", "12")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		count := 0
		for rows.Next() {
			count++
		}
		if rows.Err() != nil || count != want {
			t.Fatal("shared current-authority role projection changed", count, rows.Err())
		}
	}
	checkRoles(2)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_sources SET active=false WHERE provider_id='snapshot'`); err != nil {
		t.Fatal(err)
	}
	checkRoles(1)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_sources SET active=true WHERE provider_id='snapshot'`); err != nil {
		t.Fatal(err)
	}
	next := input
	next.OriginalFlowStartedAt = next.OriginalFlowStartedAt.Add(time.Microsecond)
	next.RoleIDs = []organization.ID{}
	write, args, err := organizationpg.OAuth2RoleSnapshotStoreStatement(snapshotStoreUpdate(t, next, member))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if tag, err := tx.Exec(f.ctx, write, args...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("transactional snapshot write failed", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	checkRoles(2)
	if tag, err := f.pool.Raw().Exec(f.ctx, write, args...); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("snapshot withdrawal failed", err)
	}
	checkRoles(1)
	if _, err := repo.PrepareProviderRoleGrantUpdate(f.ctx, issuer, member, 9); err == nil {
		t.Fatal("withdrawn snapshot silently became issuer evidence")
	}
}
