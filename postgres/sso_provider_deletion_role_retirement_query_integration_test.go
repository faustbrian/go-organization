//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// This is a serial isolated warm measurement, not a production SLA or
// contention benchmark. Each measured mutation is rolled back.
func TestSSOProviderDeletionRoleRetirementRepresentativeQueryCost(t *testing.T) {
	if os.Getenv("GOLIB_ORGANIZATION_PROVIDER_DELETION_PERFORMANCE") != "1" {
		t.Skip("explicit representative query measurement only")
	}
	f, _ := roleRetirementFixture(t)
	for _, statement := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'org-test-basic','skew-'||lpad(i::text,6,'0'),'active',1 FROM generate_series(1,8192) i`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT tenant_id,$1,user_id,'member','active',1,1 FROM identity.users WHERE tenant_id='org-test-basic' AND user_id LIKE 'skew-%'`,
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active) SELECT 'org-test-basic',$1,'noise-'||i,1,2,true FROM generate_series(1,64) i UNION ALL SELECT 'org-test-basic',$1,'dense-provider',1,2,true`,
		`INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids) SELECT tenant_id,organization_id,user_id,p,1,2,1,now(),now(),'{}' FROM organization.memberships CROSS JOIN LATERAL (VALUES ('dense-provider'),('noise-'||((substring(user_id from 6)::int%64)+1))) providers(p) WHERE tenant_id='org-test-basic' AND organization_id=$1 AND user_id LIKE 'skew-%'`,
	} {
		var args []any
		if strings.Contains(statement, "$1") {
			args = []any{string(metadataOrganization)}
		}
		if _, err := f.pool.Raw().Exec(f.ctx, statement, args...); err != nil {
			t.Fatal("representative provider skew", err)
		}
	}
	cascade := bytes.Repeat([]byte{2}, 16)
	if _, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, "org-test-basic", string(metadataOrganization), "dense-provider", "2", "2", cascade); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE organization.provider_role_sources; ANALYZE organization.provider_role_grants; ANALYZE organization.provider_role_retirements`); err != nil {
		t.Fatal(err)
	}
	var engine, indexes, columns string
	var count int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),(SELECT count(*) FROM organization.provider_role_grants),
(SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename='provider_role_grants'),
(SELECT string_agg(column_name||'='||COALESCE(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='organization' AND table_name='provider_role_grants')`).Scan(&engine, &count, &indexes, &columns); err != nil || count != 16450 {
		t.Fatal("representative fixture context", count, err)
	}
	t.Logf("isolated %s; retained links=%d; dense provider=8192,64 noise providers=128 each,all skew links empty-role; columns=%s; indexes=%s; no concurrent load", engine, count, columns, indexes)
	for _, tc := range []struct {
		name, tenant, provider, after string
		want                          int
	}{
		{"first", "org-test-basic", "dense-provider", "", 64},
		{"after", "org-test-basic", "dense-provider", "skew-004096", 64},
		{"last", "org-test-basic", "dense-provider", "skew-008191", 1},
		{"exhausted", "org-test-basic", "dense-provider", "skew-008192", 0},
		{"sparse", "org-test-basic", "noise-1", "", 64},
		{"provider-miss", "org-test-basic", "missing", "", 0},
		{"tenant-miss", "org-test-scope", "dense-provider", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []any{tc.tenant, string(metadataOrganization), tc.provider, tc.after}
			var samples [3]time.Duration
			for i := range samples {
				tx := providerDeletionMeasurementTx(t, f)
				query := organizationpg.SSOProviderRoleRetirementTestSQL["page"]
				if i == 0 {
					var plan []byte
					if err := tx.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query, args...).Scan(&plan); err != nil {
						t.Fatal(err)
					}
					var report []struct {
						Plan directoryMembershipPlan
					}
					if err := json.Unmarshal(plan, &report); err != nil || len(report) != 1 || report[0].Plan.examined() > 64 || strings.Contains(string(plan), `"Node Type": "Seq Scan"`) || !strings.Contains(string(plan), "organization_provider_role_retirement_inventory") {
						t.Fatalf("provider page scanned unrelated or filtered link rows: %s (%v)", plan, err)
					}
					t.Logf("exact page SQL=%s; Go bindings=string,string,string,string; plan=%s", query, plan)
				}
				started := time.Now()
				rows, err := tx.Query(f.ctx, query, args...)
				if err != nil {
					t.Fatal(err)
				}
				var users []string
				for rows.Next() {
					var user string
					if err := rows.Scan(&user); err != nil {
						t.Fatal(err)
					}
					users = append(users, user)
				}
				rows.Close()
				samples[i] = time.Since(started)
				if rows.Err() != nil || len(users) != tc.want {
					t.Fatal("exact provider page result", len(users), rows.Err())
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			t.Logf("three plain warm page samples=%v; begin,rollback and assertions excluded", samples)
		})
	}
	args := []any{"org-test-basic", string(metadataOrganization), "dense-provider", cascade, "1", "2", "2"}
	for sample := range 3 {
		tx := providerDeletionMeasurementTx(t, f)
		started := time.Now()
		var generation, mapping string
		if err := tx.QueryRow(f.ctx, organizationpg.SSOProviderRoleRetirementTestSQL["source"], args[:4]...).Scan(&generation, &mapping); err != nil || generation != "2" || mapping != "2" {
			t.Fatal("exact tombstone source lock", err)
		}
		if sample == 0 {
			providerDeletionMeasurementPlan(t, f, tx, organizationpg.SSOProviderRoleRetirementTestSQL["source"], args[:4], false)
		}
		for _, name := range []string{"create", "checkpoint", "retire", "advance"} {
			query := organizationpg.SSOProviderRoleRetirementTestSQL[name]
			bindings := args
			if name == "retire" {
				bindings = append(append([]any{}, args[:4]...), `["skew-000001","skew-000002"]`)
			} else if name == "advance" {
				bindings = append(append([]any{}, args...), "0", "skew-000002", false)
			}
			if sample == 0 {
				if _, err := tx.Exec(f.ctx, `SAVEPOINT retirement_plan`); err != nil {
					t.Fatal(err)
				}
				providerDeletionMeasurementPlan(t, f, tx, query, bindings, false)
				if _, err := tx.Exec(f.ctx, `ROLLBACK TO SAVEPOINT retirement_plan; RELEASE SAVEPOINT retirement_plan`); err != nil {
					t.Fatal(err)
				}
			}
			if name == "checkpoint" {
				var revision, after string
				var exhausted bool
				if err := tx.QueryRow(f.ctx, query, bindings...).Scan(&revision, &after, &exhausted); err != nil || revision != "0" || after != "" || exhausted {
					t.Fatal("new exact checkpoint", err)
				}
			} else if tag, err := tx.Exec(f.ctx, query, bindings...); err != nil || tag.RowsAffected() != map[string]int64{"create": 1, "retire": 2, "advance": 1}[name] {
				t.Fatal("exact bounded mutation", name, err)
			}
		}
		// Stale CAS must not move the retained cursor or repeat retirement.
		miss := append(append([]any{}, args...), "0", "skew-000003", false)
		if tag, err := tx.Exec(f.ctx, organizationpg.SSOProviderRoleRetirementTestSQL["advance"], miss...); err != nil || tag.RowsAffected() != 0 {
			t.Fatal("stale checkpoint CAS advanced", err)
		}
		if _, err := tx.Exec(f.ctx, `SET CONSTRAINTS ALL IMMEDIATE`); err != nil {
			t.Fatal("retained retirement guards", err)
		}
		t.Logf("source/create/lock/retire-two/advance/stale-CAS/deferred-guards sample %d=%v; actual string,string,string,[]byte,string,string,string bindings; mutations bounded to two links and one checkpoint", sample, time.Since(started))
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
}
