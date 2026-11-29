//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

const projectProviderDeletion = `SELECT organization.project_provider_role_source_deletion($1,$2,$3,$4::numeric,$5::numeric,$6::bytea)`

func TestProviderRoleSourceDeletionObservationFollowsCommittedScope(t *testing.T) {
	f := providerDeletionFixture(t)
	repo, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	const tenant, provider = "org-test-basic", "scim-origin"
	observe := func(tenant identity.TenantID, org, provider organization.ID, want bool) {
		t.Helper()
		deleted, err := repo.HasSSOProviderDeletion(f.ctx, tenant, org, provider)
		if err != nil || deleted != want {
			t.Fatalf("committed deletion for %s/%s/%s = %v, %v; want %v", tenant, org, provider, deleted, err, want)
		}
	}
	observe(tenant, metadataOrganization, provider, false)
	if _, err := f.pool.Raw().Exec(f.ctx,
		`SELECT organization.project_provider_role_source($1,$2,$3,1,2,false)`, tenant, string(metadataOrganization), provider); err != nil {
		t.Fatal(err)
	}
	observe(tenant, metadataOrganization, provider, false)

	cascade := bytes.Repeat([]byte{0x31}, 16)
	args := []any{tenant, string(metadataOrganization), provider, "2", "2", cascade}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err := tx.Exec(f.ctx, projectProviderDeletion, args...); err != nil {
		t.Fatal(err)
	}
	observe(tenant, metadataOrganization, provider, false)
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	observe(tenant, metadataOrganization, provider, false)

	if _, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, args...); err != nil {
		t.Fatal(err)
	}
	observe(tenant, metadataOrganization, provider, true)
	observe("org-test-scope", metadataOrganization, provider, false)
	observe(tenant, "other-organization", provider, false)
	observe(tenant, metadataOrganization, "other-provider", false)
	if seen, err := repo.HasSSOProviderDeletion(f.ctx, tenant, metadataOrganization, ""); seen || !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatalf("invalid provider must give no observation: %v, %v", seen, err)
	}
}

func providerDeletionFixture(t *testing.T) *orgFixture {
	t.Helper()
	f := newOrgFixture(t, organizationpg.DynamicRoleMigrationSource{Version: 305},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 306},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 307},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 308, ValidationVersion: 309})
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	return f
}

func providerDeletionEpoch(t *testing.T, f *orgFixture) string {
	t.Helper()
	var version string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text FROM organization.organizations WHERE tenant_id='org-test-basic' AND organization_id=$1`, string(metadataOrganization)).Scan(&version); err != nil {
		t.Fatal(err)
	}
	return version
}

func assertProviderDeletionError(t *testing.T, err error, code string) {
	t.Helper()
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != code {
		t.Fatalf("expected PostgreSQL %s, got %v", code, err)
	}
}

func TestProviderRoleSourceDeletionBumpsOnceAndRetainsProvenance(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		seed, active, grants bool
	}{
		{"active-grants", true, true, true},
		{"active-no-grants", true, true, false},
		{"inactive-grants", true, false, true},
		{"inactive-no-grants", true, false, false},
		{"unseeded", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := providerDeletionFixture(t)
			if tc.seed {
				seedProviderRoleGrant(t, f, "provider", []string{"reader"})
				if !tc.active {
					// Establish a preexisting inactive row without the projection's
					// grant-sensitive transition obscuring the deletion assertion.
					if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_grants SET role_ids='{}'`); err != nil {
						t.Fatal(err)
					}
					if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_sources SET active=false`); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_grants SET role_ids=$1`, map[bool][]string{true: {"reader"}, false: {}}[tc.grants]); err != nil {
					t.Fatal(err)
				}
			}
			if got := providerDeletionEpoch(t, f); got != "2" {
				t.Fatal("unexpected initial policy", got)
			}
			cascade := bytes.Repeat([]byte{1}, 16)
			for attempt := 0; attempt < 2; attempt++ {
				if _, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, "org-test-basic", string(metadataOrganization), "provider", "2", "2", cascade); err != nil {
					t.Fatal("deletion or exact retry failed", err)
				}
				if got := providerDeletionEpoch(t, f); got != "3" {
					t.Fatal("deletion did not bump exactly once", got)
				}
			}
			_, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, "org-test-basic", string(metadataOrganization), "provider", "2", "2", bytes.Repeat([]byte{2}, 16))
			assertProviderDeletionError(t, err, "23514")
			var active bool
			var retained []byte
			var generation string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,deletion_cascade_id,generation::text FROM organization.provider_role_sources WHERE provider_id='provider'`).Scan(&active, &retained, &generation); err != nil || active || generation != "2" || !bytes.Equal(retained, cascade) {
				t.Fatal("deletion provenance or successor generation missing or source still active", err)
			}
			for _, query := range []string{
				`SELECT organization.project_provider_role_source('org-test-basic',$1,'provider',2,2,true)`,
				`UPDATE organization.provider_role_sources SET active=true WHERE organization_id=$1`,
				`UPDATE organization.provider_role_sources SET deletion_cascade_id=NULL WHERE organization_id=$1`,
				`UPDATE organization.provider_role_sources SET deletion_cascade_id=decode(repeat('02',16),'hex') WHERE organization_id=$1`,
			} {
				_, err := f.pool.Raw().Exec(f.ctx, query, string(metadataOrganization))
				assertProviderDeletionError(t, err, "23514")
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source('org-test-basic',$1,'provider',2,2,false)`, string(metadataOrganization)); err != nil {
				t.Fatal("old inactive writer cannot preserve deletion tombstone", err)
			}
			if got := providerDeletionEpoch(t, f); got != "3" {
				t.Fatal("old writer advanced deletion policy", got)
			}
		})
	}
}

func TestProviderRoleSourceDeletionRejectsStaleAndMalformedInputsAtomically(t *testing.T) {
	f := providerDeletionFixture(t)
	seedProviderRoleGrant(t, f, "provider", []string{"reader"})
	for _, tc := range []struct {
		name, tenant, org, generation, mapping string
		cascade                                []byte
	}{
		{"old-generation", "org-test-basic", string(metadataOrganization), "0", "2", bytes.Repeat([]byte{1}, 16)},
		{"current-generation", "org-test-basic", string(metadataOrganization), "1", "2", bytes.Repeat([]byte{1}, 16)},
		{"future-generation", "org-test-basic", string(metadataOrganization), "3", "2", bytes.Repeat([]byte{1}, 16)},
		{"old-mapping", "org-test-basic", string(metadataOrganization), "2", "1", bytes.Repeat([]byte{1}, 16)},
		{"future-mapping", "org-test-basic", string(metadataOrganization), "2", "3", bytes.Repeat([]byte{1}, 16)},
		{"null-cascade", "org-test-basic", string(metadataOrganization), "2", "2", nil},
		{"zero-cascade", "org-test-basic", string(metadataOrganization), "2", "2", make([]byte, 16)},
		{"short-cascade", "org-test-basic", string(metadataOrganization), "2", "2", []byte{1}},
		{"wrong-tenant", "org-test-scope", string(metadataOrganization), "2", "2", bytes.Repeat([]byte{1}, 16)},
		{"wrong-org", "org-test-basic", "missing-org", "2", "2", bytes.Repeat([]byte{1}, 16)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, tc.tenant, tc.org, "provider", tc.generation, tc.mapping, tc.cascade); err == nil {
				t.Fatal("invalid deletion accepted")
			}
			if got := providerDeletionEpoch(t, f); got != "2" {
				t.Fatal("failed deletion advanced policy", got)
			}
			var unchanged bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active AND generation=1 AND mapping_version=2 AND deletion_cascade_id IS NULL FROM organization.provider_role_sources WHERE provider_id='provider'`).Scan(&unchanged); err != nil || !unchanged {
				t.Fatal("failed deletion changed source", err)
			}
		})
	}
}

func TestProviderRoleSourceDeletionRollbackOverflowAndNowait(t *testing.T) {
	f := providerDeletionFixture(t)
	seedProviderRoleGrant(t, f, "provider", []string{"reader"})
	cascade := bytes.Repeat([]byte{1}, 16)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, projectProviderDeletion, "org-test-basic", string(metadataOrganization), "provider", "2", "2", cascade); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := providerDeletionEpoch(t, f); got != "2" {
		t.Fatal("rollback retained policy bump", got)
	}

	blocker, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(f.ctx)
	if _, err := blocker.Exec(f.ctx, `SELECT 1 FROM organization.organizations WHERE tenant_id='org-test-basic' AND organization_id=$1 FOR NO KEY UPDATE`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	_, err = f.pool.Raw().Exec(f.ctx, projectProviderDeletion, "org-test-basic", string(metadataOrganization), "provider", "2", "2", cascade)
	assertProviderDeletionError(t, err, "55P03")
	if err := blocker.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET version=18446744073709551615 WHERE tenant_id='org-test-basic'`); err != nil {
		t.Fatal(err)
	}
	_, err = f.pool.Raw().Exec(f.ctx, projectProviderDeletion, "org-test-basic", string(metadataOrganization), "provider", "2", "2", cascade)
	assertProviderDeletionError(t, err, "22003")
	var active bool
	var provenance []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,deletion_cascade_id FROM organization.provider_role_sources WHERE provider_id='provider'`).Scan(&active, &provenance); err != nil || !active || provenance != nil {
		t.Fatal("failed commit retained retired source or provenance", err)
	}
}

func TestProviderRoleSourceDeletionPreservesOrdinaryProjection(t *testing.T) {
	f := providerDeletionFixture(t)
	seedProviderRoleGrant(t, f, "with-grants", []string{"reader"})
	seedProviderRoleGrant(t, f, "without-grants", []string{})
	for _, tc := range []struct{ provider, epoch string }{{"without-grants", "2"}, {"with-grants", "3"}} {
		if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source('org-test-basic',$1,$2,2,2,false)`, string(metadataOrganization), tc.provider); err != nil {
			t.Fatal("ordinary retirement failed", err)
		}
		if got := providerDeletionEpoch(t, f); got != tc.epoch {
			t.Fatal("ordinary grant-sensitive policy changed", got)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source('org-test-basic',$1,$2,3,2,true)`, string(metadataOrganization), tc.provider); err != nil {
			t.Fatal("ordinary later generation activation failed", err)
		}
	}
}

func TestProviderRoleSourceDeletionRequiresAdvanceableOrganization(t *testing.T) {
	f := providerDeletionFixture(t)
	seedProviderRoleGrant(t, f, "provider", []string{"reader"})
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations
 SET state='archived' WHERE tenant_id='org-test-basic' AND organization_id=$1`, string(metadataOrganization)); err != nil {
		t.Fatal("establish inactive organization fixture", err)
	}
	_, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, "org-test-basic", string(metadataOrganization), "provider", "2", "2", bytes.Repeat([]byte{1}, 16))
	assertProviderDeletionError(t, err, "23514")
	var unchanged bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active AND generation=1 AND deletion_cascade_id IS NULL
 FROM organization.provider_role_sources WHERE provider_id='provider'`).Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("a deletion marker committed without its owning organization epoch", err)
	}
}
