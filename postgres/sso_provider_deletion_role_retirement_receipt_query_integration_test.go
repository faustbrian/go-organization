//go:build integration

package postgres_test

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// Native warm samples measure the incremental immutable-proof queries, not a
// production SLA. Synthetic retained history exercises 8192 command keys and
// source revisions without manufacturing half a million unrelated grant rows.
func TestSSOProviderDeletionRoleRetirementReceiptRepresentativeQueryCost(t *testing.T) {
	if os.Getenv("GOLIB_ORGANIZATION_PROVIDER_DELETION_PERFORMANCE") != "1" {
		t.Skip("explicit representative query measurement only")
	}
	f, p := roleReceiptFixture(t)
	coordinator, command, plan := roleRetirementNativeCommand(t, f, p.roleRetirementWorkOwner)
	if out, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("initial real checkpoint", err)
	}
	_, err := f.pool.Raw().Exec(f.ctx, `DO $seed$
DECLARE i integer;
BEGIN
 FOR i IN 1..8192 LOOP
  IF i>1 THEN
   UPDATE organization.provider_role_retirements SET revision=revision+1
   WHERE tenant_id='org-test-basic' AND provider_id='provider';
  END IF;
  INSERT INTO organization.provider_role_retirement_receipts
  (tenant_id,organization_id,provider_id,cascade_id,cascade_generation,source_generation,mapping_version,command_id,expected_revision,resulting_revision,retired_count,exhausted)
  SELECT tenant_id,organization_id,provider_id,cascade_id,cascade_generation,source_generation,mapping_version,
   decode(lpad(to_hex(i),32,'0'),'hex'),revision-1,revision,64,false
  FROM organization.provider_role_retirements WHERE tenant_id='org-test-basic' AND provider_id='provider';
 END LOOP;
 UPDATE organization.provider_role_retirements SET revision=revision+1
 WHERE tenant_id='org-test-basic' AND provider_id='provider';
END;
$seed$;
ANALYZE organization.provider_role_retirement_receipts;
ANALYZE organization.provider_role_retirements;
ANALYZE organization.provider_role_sources;`)
	if err != nil {
		t.Fatal("representative retained batch history", err)
	}
	var engine, indexes, columns string
	var count int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),(SELECT count(*) FROM organization.provider_role_retirement_receipts),
(SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename='provider_role_retirement_receipts'),
(SELECT string_agg(column_name||'='||COALESCE(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY ordinal_position) FROM information_schema.columns WHERE table_schema='organization' AND table_name='provider_role_retirement_receipts')`).Scan(&engine, &count, &indexes, &columns); err != nil || count != 8192 {
		t.Fatal("representative proof context", count, err)
	}
	t.Logf("isolated %s; receipts=%d, one dense provider, current checkpoint=8193; columns=%s; indexes=%s; warm samples; no concurrent load", engine, count, columns, indexes)
	cascade, _ := base64.RawURLEncoding.DecodeString(string(p.scope.CascadeID))
	for _, tc := range []struct {
		name, tenant, provider, expected, recovery string
		command                                    uint64
		found                                      bool
	}{
		{"first", "org-test-basic", "provider", "0", "committed", 1, true},
		{"last", "org-test-basic", "provider", "8191", "committed", 8192, true},
		{"advanced-missing", "org-test-basic", "provider", "8192", "unknown", 8193, false},
		{"unchanged-missing", "org-test-basic", "provider", "8193", "not_committed", 8193, false},
		{"foreign-provider", "org-test-basic", "other-provider", "0", "unknown", 1, false},
		{"foreign-tenant", "org-test-scope", "provider", "0", "unknown", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := make([]byte, 16)
			binary.BigEndian.PutUint64(raw[8:], tc.command)
			args := []any{tc.tenant, string(p.scope.OrganizationID), tc.provider, cascade, "1", "2", "2", raw, tc.expected}
			for _, name := range []string{"receipt", "current", "recover"} {
				var samples [3]time.Duration
				for sample := range samples {
					tx := providerDeletionMeasurementTx(t, f)
					query := organizationpg.SSOProviderRoleRetirementReceiptTestSQL[name]
					bindings := args
					if name == "current" {
						bindings = args[:7]
					}
					if sample == 0 {
						providerDeletionMeasurementPlan(t, f, tx, query, bindings, false)
					}
					started := time.Now()
					rows, err := tx.Query(f.ctx, query, bindings...)
					if err != nil {
						t.Fatal("native typed proof read", err)
					}
					found := rows.Next()
					if name == "recover" {
						var status string
						if !found || rows.Scan(&status) != nil || status != tc.recovery {
							t.Fatal("wrong exact recovery classification", status, tc.recovery)
						}
					} else if name == "receipt" && found {
						var revision string
						var retired int16
						var exhausted bool
						want, _ := strconv.ParseUint(tc.expected, 10, 64)
						if err := rows.Scan(&revision, &retired, &exhausted); err != nil || revision != strconv.FormatUint(want+1, 10) || retired != 64 || exhausted {
							t.Fatal("wrong exact batch result", revision, retired, exhausted, err)
						}
					} else if name == "current" && found {
						var revision string
						var exhausted bool
						if err := rows.Scan(&revision, &exhausted); err != nil || revision != "8193" || exhausted {
							t.Fatal("wrong current checkpoint", revision, exhausted, err)
						}
					}
					if name == "receipt" && found != tc.found || rows.Next() {
						t.Fatal("receipt read invented or duplicated evidence")
					}
					rows.Close()
					samples[sample] = time.Since(started)
					if rows.Err() != nil {
						t.Fatal(rows.Err())
					}
					if err := tx.Rollback(f.ctx); err != nil {
						t.Fatal(err)
					}
				}
				t.Logf("%s native bindings=string,string,string,[]byte,string,string,string[,[]byte,string]; plain samples=%v; begin/rollback/assertions excluded", name, samples)
			}
		})
	}
	for sample := range 3 {
		tx := providerDeletionMeasurementTx(t, f)
		raw := make([]byte, 16)
		binary.BigEndian.PutUint64(raw[8:], 8193)
		args := []any{string(p.scope.TenantID), string(p.scope.OrganizationID), string(p.scope.ProviderID), cascade, "1", "2", "2", raw, "8192", "8193", int64(64), false}
		query := organizationpg.SSOProviderRoleRetirementReceiptTestSQL["insert"]
		if sample == 0 {
			if _, err := tx.Exec(f.ctx, `SAVEPOINT proof_plan`); err != nil {
				t.Fatal(err)
			}
			providerDeletionMeasurementPlan(t, f, tx, query, args, false)
			if _, err := tx.Exec(f.ctx, `ROLLBACK TO SAVEPOINT proof_plan; RELEASE SAVEPOINT proof_plan`); err != nil {
				t.Fatal(err)
			}
		}
		started := time.Now()
		if tag, err := tx.Exec(f.ctx, query, args...); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("bounded proof insert", err)
		}
		t.Logf("insert sample %d=%v; bindings=string,string,string,[]byte,string,string,string,[]byte,string,string,int64,bool; includes exact checkpoint guard, two unique indexes; rolled back", sample, time.Since(started))
		if err := tx.Rollback(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, receipted := range []bool{false, true} {
		if !receipted {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_grants SET retired_deletion_cascade_id=$1 WHERE provider_id='provider' AND retired_deletion_cascade_id IS NULL`, cascade); err != nil {
				t.Fatal("terminal retained link", err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_retirements SET revision=revision+1,after_user_id='retire-064',exhausted=true WHERE provider_id='provider'`); err != nil {
				t.Fatal("terminal checkpoint", err)
			}
		} else {
			raw := make([]byte, 16)
			binary.BigEndian.PutUint64(raw[8:], 8194)
			if _, err := f.pool.Raw().Exec(f.ctx, organizationpg.SSOProviderRoleRetirementReceiptTestSQL["insert"], string(p.scope.TenantID), string(p.scope.OrganizationID), string(p.scope.ProviderID), cascade, "1", "2", "2", raw, "8193", "8194", int64(1), true); err != nil {
				t.Fatal("terminal proof", err)
			}
		}
		var samples [3]time.Duration
		for sample := range samples {
			tx := providerDeletionMeasurementTx(t, f)
			query := organizationpg.SSOProviderRoleRetirementReceiptTestSQL["terminal"]
			args := []any{string(p.scope.TenantID), string(p.scope.OrganizationID), string(p.scope.ProviderID), cascade, "1", "2", "2"}
			if sample == 0 {
				providerDeletionMeasurementPlan(t, f, tx, query, args, false)
			}
			started := time.Now()
			rows, err := tx.Query(f.ctx, query, args...)
			if err != nil {
				t.Fatal(err)
			}
			found := rows.Next()
			if found != receipted || rows.Next() {
				t.Fatal("terminal query inferred command without exact proof", found, receipted)
			}
			rows.Close()
			samples[sample] = time.Since(started)
			if rows.Err() != nil {
				t.Fatal(rows.Err())
			}
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("terminal proof present=%t; actual string,string,string,[]byte,string,string,string bindings; plain warm samples=%v", receipted, samples)
	}
}
