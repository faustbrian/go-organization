//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
)

// This opt-in measurement uses a disposable native schema and warm, serial,
// uncontended queries. It is not a production SLA or contention benchmark.
func TestProviderRoleSourceDeletionRepresentativeQueryCost(t *testing.T) {
	if os.Getenv("GOLIB_ORGANIZATION_PROVIDER_DELETION_PERFORMANCE") != "1" {
		t.Skip("explicit representative query measurement only")
	}
	f := newOrgFixture(t,
		organizationpg.CredentialAuthorityMigrationSource{Version: 304},
		organizationpg.DynamicRoleMigrationSource{Version: 305},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 306},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 307},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 308, ValidationVersion: 309},
	)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	seedProviderRoleGrant(t, f, "with-grants", []string{"reader"})
	for _, sql := range []string{
		`INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count)
SELECT tenant,'plan-'||n,'plan-'||n,'Deletion query fixture','active',1,1,1
FROM unnest(ARRAY['org-test-basic','org-test-scope','org-test-target']) tenant CROSS JOIN generate_series(1,400) n`,
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
SELECT tenant_id,organization_id,'distributed-'||n,1,2,true
FROM organization.organizations CROSS JOIN generate_series(1,5) n WHERE organization_id LIKE 'plan-%'`,
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
SELECT 'org-test-basic',$1,'dense-'||n,1,2,true FROM generate_series(1,18000) n`,
	} {
		var args []any
		if strings.Contains(sql, "$1") {
			args = []any{string(metadataOrganization)}
		}
		if _, err := f.pool.Raw().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal("representative deletion fixture", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE organization.organizations; ANALYZE organization.provider_role_sources; ANALYZE organization.provider_role_grants`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var owners, sources, dense int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
(SELECT string_agg(table_name||'.'||column_name||'='||COALESCE(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_name,ordinal_position) FROM information_schema.columns WHERE table_schema='organization' AND table_name IN ('organizations','provider_role_sources','provider_role_grants')),
(SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename IN ('organizations','provider_role_sources','provider_role_grants')),
(SELECT count(*) FROM organization.organizations),(SELECT count(*) FROM organization.provider_role_sources),
(SELECT count(*) FROM organization.provider_role_sources WHERE tenant_id='org-test-basic' AND organization_id=$1)`, string(metadataOrganization)).Scan(&engine, &columns, &indexes, &owners, &sources, &dense); err != nil {
		t.Fatal(err)
	}
	if owners != 1201 || sources != 24001 || dense != 18001 {
		t.Fatal("unexpected representative cardinality", owners, sources, dense)
	}
	t.Logf("isolated %s; owners=%d sources=%d dense-org-sources=%d; three tenants, 400 distributed organizations each, five sources per distributed org; no concurrent writers; columns=%s; indexes=%s", engine, owners, sources, dense, columns, indexes)

	measureProviderDeletionObservation(t, f)

	// These are the exact organization statements selected by the authority
	// reader. The original SHARE remains the predecessor, not a second writer.
	const ownerQuery = `SELECT version::text,credential_version::text
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='active' FOR `
	for _, scope := range []struct{ name, tenant, org string }{
		{"dense", "org-test-basic", string(metadataOrganization)},
		{"sparse", "org-test-target", "plan-400"},
		{"no-match", "org-test-basic", "missing"},
	} {
		for _, lock := range []string{"SHARE", "NO KEY UPDATE"} {
			t.Run(scope.name+"/"+lock, func(t *testing.T) {
				args := []any{scope.tenant, scope.org}
				samples := make([]time.Duration, 7)
				for i := range samples {
					tx := providerDeletionMeasurementTx(t, f)
					if i == 0 {
						providerDeletionMeasurementPlan(t, f, tx, ownerQuery+lock, args, true)
					}
					started := time.Now()
					var version, credential string
					err := tx.QueryRow(f.ctx, ownerQuery+lock, args...).Scan(&version, &credential)
					samples[i] = time.Since(started)
					if scope.name == "no-match" {
						if !errors.Is(err, pgx.ErrNoRows) {
							t.Fatal("absent organization lock", err)
						}
					} else if err != nil || credential != "1" || version == "" {
						t.Fatal("organization authority lock result", version, credential, err)
					}
					if err := tx.Rollback(f.ctx); err != nil {
						t.Fatal(err)
					}
				}
				t.Logf("SQL=%s; Go bindings string/string=%v; seven warm statement samples=%v; excludes acquisition and begin/rollback", ownerQuery+lock, args, samples)
			})
		}
	}

	for _, tc := range []struct {
		name, tenant, org, provider, generation string
		retry                                   bool
	}{
		{"unseeded-insert", "org-test-basic", string(metadataOrganization), "unseeded", "1", false},
		{"dense-upsert-no-grants", "org-test-basic", string(metadataOrganization), "dense-9000", "2", false},
		{"sparse-upsert", "org-test-target", "plan-400", "distributed-3", "2", false},
		{"upsert-with-grants", "org-test-basic", string(metadataOrganization), "with-grants", "2", false},
		{"retained-provenance-retry", "org-test-basic", string(metadataOrganization), "dense-9000", "2", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cascade := bytes.Repeat([]byte{0x71}, 16)
			args := []any{tc.tenant, tc.org, tc.provider, tc.generation, "2", cascade}
			projectionSamples, deferredSamples := make([]time.Duration, 7), make([]time.Duration, 7)
			for i := range projectionSamples {
				tx := providerDeletionMeasurementTx(t, f)
				if tc.retry {
					if _, err := tx.Exec(f.ctx, projectProviderDeletion, args...); err != nil {
						t.Fatal("prepare retained provenance", err)
					}
					if _, err := tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE; SET CONSTRAINTS ALL DEFERRED`); err != nil {
						t.Fatal(err)
					}
				}
				var before, after int64
				if err := tx.QueryRow(f.ctx, `SELECT version::bigint FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, tc.tenant, tc.org).Scan(&before); err != nil {
					t.Fatal(err)
				}
				// Hold the same organization lock as the real provider-deletion
				// fence before projection and deferred policy work.
				if _, err := tx.Exec(f.ctx, ownerQuery+"NO KEY UPDATE", tc.tenant, tc.org); err != nil {
					t.Fatal(err)
				}
				started := time.Now()
				if i == 0 {
					providerDeletionMeasurementPlan(t, f, tx, projectProviderDeletion, args, false)
				} else if _, err := tx.Exec(f.ctx, projectProviderDeletion, args...); err != nil {
					t.Fatal("native deletion projection", err)
				}
				projectionSamples[i] = time.Since(started)
				started = time.Now()
				if _, err := tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
					t.Fatal("deferred organization policy bump", err)
				}
				deferredSamples[i] = time.Since(started)
				var retained bool
				if err := tx.QueryRow(f.ctx, `SELECT NOT active AND generation=$4::numeric AND mapping_version=$5::numeric AND deletion_cascade_id=$6::bytea
FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3`, args...).Scan(&retained); err != nil || !retained {
					t.Fatal("deletion projection did not retain exact provenance", err)
				}
				if err := tx.QueryRow(f.ctx, `SELECT version::bigint FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, tc.tenant, tc.org).Scan(&after); err != nil {
					t.Fatal(err)
				}
				want := before + 1
				if tc.retry {
					want = before
				}
				if after != want {
					t.Fatal("deferred policy epoch", before, after, want)
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("SQL=%s; Go bindings string/string/string/string/string/[]byte; generation=%s mapping=2; projection samples=%v (first instrumented by EXPLAIN, remaining six plain); deferred constraint samples=%v; all writes rolled back; excludes acquisition, begin/rollback and result assertions; outer function plan does not expose nested PL/pgSQL plans", projectProviderDeletion, tc.generation, projectionSamples, deferredSamples)
		})
	}
}

func measureProviderDeletionObservation(t *testing.T, f *orgFixture) {
	t.Helper()
	query := organizationpg.HasSSOProviderDeletionTestSQL
	// New check: measure its incremental cost using the same populated schema
	// and exact string bindings as the runtime owner read.
	for _, tc := range []struct {
		name, tenant, org, provider string
		deleted                     bool
	}{
		{"dense-tombstone", "org-test-basic", string(metadataOrganization), "dense-9000", true},
		{"sparse-tombstone", "org-test-target", "plan-400", "distributed-3", true},
		{"ordinary-source", "org-test-basic", string(metadataOrganization), "dense-1", false},
		{"absent-source", "org-test-basic", string(metadataOrganization), "missing-provider", false},
	} {
		t.Run("observation/"+tc.name, func(t *testing.T) {
			tx := providerDeletionMeasurementTx(t, f)
			args := []any{tc.tenant, tc.org, tc.provider}
			if tc.deleted {
				if _, err := tx.Exec(f.ctx, projectProviderDeletion, tc.tenant, tc.org, tc.provider, "2", "2", bytes.Repeat([]byte{0x73}, 16)); err != nil {
					t.Fatal(err)
				}
			}
			var wire []byte
			if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var results []struct {
				Plan directoryMembershipPlan
			}
			if err := json.Unmarshal(wire, &results); err != nil || len(results) != 1 {
				t.Fatal("decode exact provider lookup plan", err)
			}
			if results[0].Plan.examined() > 1 || strings.Contains(string(wire), `"Node Type": "Seq Scan"`) ||
				!strings.Contains(string(wire), "provider_role_sources_pkey") {
				t.Fatalf("provider lookup traversed unrelated sources: %s", wire)
			}
			samples := make([]time.Duration, 7)
			for i := range samples {
				started := time.Now()
				var deleted bool
				err := tx.QueryRow(f.ctx, query, args...).Scan(&deleted)
				samples[i] = time.Since(started)
				if err != nil || deleted != tc.deleted {
					t.Fatalf("scoped provider tombstone = %v, %v; want %v", deleted, err, tc.deleted)
				}
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			t.Logf("SQL=%s; bindings string/string/string; tombstone=%v; seven warm samples=%v; plan=%s", query, tc.deleted, samples, wire)
		})
	}
}

func providerDeletionMeasurementTx(t *testing.T, f *orgFixture) pgx.Tx {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(f.ctx) })
	if _, err := tx.Exec(f.ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	return tx
}

func providerDeletionMeasurementPlan(t *testing.T, f *orgFixture, tx pgx.Tx, query string, args []any, keyedOwner bool) {
	t.Helper()
	var wire []byte
	if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args...).Scan(&wire); err != nil {
		t.Fatal("deletion measurement plan", err)
	}
	var report []struct {
		Plan directoryMembershipPlan
		MS   float64 `json:"Execution Time"`
	}
	if err := json.Unmarshal(wire, &report); err != nil || len(report) != 1 {
		t.Fatal("decode deletion measurement plan", err)
	}
	if keyedOwner && (report[0].Plan.examined() > 1 || strings.Contains(string(wire), `"Node Type": "Seq Scan"`) || !strings.Contains(string(wire), "organizations_pkey")) {
		t.Fatalf("authority lookup traversed unrelated organizations: %s", wire)
	}
	t.Logf("SQL=%s; server=%.3fms; plan=%s", query, report[0].MS, wire)
}
