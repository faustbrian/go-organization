//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Synthetic native-schema, warm serial measurements are a local approximation,
// not production scale, contention, coordinator overhead or an SSO-owner fence.
// Every measured lock and mutation is released by rollback.
func TestSSOProviderDeletionDirectoryTeamGrantRepresentativePlans(t *testing.T) {
	f, owner := directoryTeamRetirementFixture(t)
	const tenant = "org-test-basic"
	org := string(metadataOrganization)
	for _, query := range []string{
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
SELECT $1,$2,'noise-'||n,2,3,true FROM generate_series(1,4096) n`,
		`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
SELECT $1,$2,'provider','connection','history-'||n,'engineering','member',7,1,n=10000
FROM generate_series(1,20000) n`,
		`INSERT INTO organization.directory_team_grants
 (tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active)
SELECT $1,$2,CASE WHEN n=1 THEN 'sparse-provider' ELSE 'noise-'||n END,'connection','sparse-'||n,'engineering','member',7,1,true
FROM generate_series(1,128) n`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, query, tenant, org); err != nil {
			t.Fatal("populate native retirement skew", err)
		}
	}
	cascade, err := base64.RawURLEncoding.DecodeString(string(owner.scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, tenant, org, "sparse-provider", "2", "3", cascade); err != nil {
		t.Fatal("sparse deletion source", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE organization.provider_role_sources; ANALYZE organization.directory_team_grants`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var sources, grants, active int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
(SELECT string_agg(table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='organization' AND table_name IN ('provider_role_sources','directory_team_grants')),
(SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='organization' AND tablename IN ('provider_role_sources','directory_team_grants')),
(SELECT count(*) FROM organization.provider_role_sources),
(SELECT count(*) FROM organization.directory_team_grants),
(SELECT count(*) FROM organization.directory_team_grants WHERE active)`).Scan(&engine, &columns, &indexes, &sources, &grants, &active); err != nil {
		t.Fatal("describe native retirement context", err)
	}
	if sources != 4100 || grants != 20132 || active != 133 {
		t.Fatalf("unexpected retirement distribution: sources=%d grants=%d active=%d", sources, grants, active)
	}
	t.Logf("isolated %s; sources=%d grants=%d active=%d; dense provider has 20000 synthetic origins with one active; 128 sparse providers have one synthetic origin each; normal planner, warm serial samples, no concurrent load; columns=%s; indexes=%s", engine, sources, grants, active, columns, indexes)
	queries := organizationpg.SSOProviderDirectoryTeamGrantRetirementTestSQL
	for _, name := range []string{"source", "grant", "retire"} {
		if queries[name] == "" {
			t.Fatal("missing actual retirement SQL", name)
		}
		t.Logf("actual %s SQL=%s", name, queries[name])
	}
	// Work bypasses pgx's inferred statement types. Preserve its fresh codec map,
	// explicit text/bytea OIDs and binary formats, including text version $8.
	execute := func(t *testing.T, tx pgx.Tx, query string, args []any) *pgconn.Result {
		t.Helper()
		codecs := pgtype.NewMap()
		values := make([][]byte, len(args))
		oids := make([]uint32, len(args))
		formats := make([]int16, len(args))
		for i, arg := range args {
			switch arg.(type) {
			case string:
				oids[i] = pgtype.TextOID
			case []byte:
				oids[i] = pgtype.ByteaOID
			default:
				t.Fatalf("nonnative binding %d: %T", i+1, arg)
			}
			formats[i] = pgtype.BinaryFormatCode
			var err error
			values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
			if err != nil {
				t.Fatal("encode Work binding", err)
			}
		}
		result := tx.Conn().PgConn().ExecParams(f.ctx, query, values, oids, formats, nil).Read()
		if result.Err != nil {
			t.Fatal("native retirement query", result.Err)
		}
		return result
	}
	checkPlan := func(t *testing.T, tx pgx.Tx, query string, args []any, index string, keys []string, examined float64) {
		t.Helper()
		result := execute(t, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args)
		if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
			t.Fatal("missing native retirement plan")
		}
		wire := result.Rows[0][0]
		var report []struct {
			Plan directoryMembershipPlan
			MS   float64 `json:"Execution Time"`
		}
		var access []struct {
			Plan directoryTeamRoleAttributionIndexPlan
		}
		if err := json.Unmarshal(wire, &report); err != nil || len(report) != 1 {
			t.Fatal("decode retirement plan", err)
		}
		if err := json.Unmarshal(wire, &access); err != nil || len(access) != 1 {
			t.Fatal("decode retirement index conditions", err)
		}
		plan := report[0].Plan
		if plan.examined() != examined || !access[0].Plan.exactIndex(index, keys) || strings.Contains(string(wire), `"Node Type": "Seq Scan"`) {
			t.Fatalf("retirement lost exact indexed work bound (want examined %.0f): %s", examined, wire)
		}
		t.Logf("Go strings use OID 25, []byte uses OID 17; all binary format; bindings=%v; examined=%.0f buffers=%d server=%.3fms; plan=%s", args, plan.examined(), plan.Hits+plan.Reads, report[0].MS, wire)
	}
	checkRows := func(t *testing.T, result *pgconn.Result, want [][]string) {
		t.Helper()
		var got [][]string
		for _, row := range result.Rows {
			var values []string
			for _, value := range row {
				values = append(values, string(value))
			}
			got = append(got, values)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("native rows=%v; want %v", got, want)
		}
	}
	for _, tc := range []struct {
		name, tenant, provider string
		cascade                []byte
		found                  bool
		examined               float64
	}{
		{"dense-hit", tenant, "provider", cascade, true, 1},
		{"sparse-hit", tenant, "sparse-provider", cascade, true, 1},
		{"provider-miss", tenant, "missing", cascade, false, 0},
		{"tenant-miss", "org-test-scope", "provider", cascade, false, 0},
		{"foreign-cascade", tenant, "provider", bytes.Repeat([]byte{2}, 16), false, 1},
		{"active-source", tenant, "noise-1", cascade, false, 1},
		{"disabled-without-tombstone", tenant, "disabled-provider", cascade, false, 1},
	} {
		t.Run("source/"+tc.name, func(t *testing.T) {
			args := []any{tc.tenant, org, tc.provider, tc.cascade}
			var want [][]string
			if tc.found {
				want = [][]string{{"2", "3"}}
			}
			var samples [7]time.Duration
			for sample := range samples {
				tx := providerDeletionMeasurementTx(t, f)
				if sample == 0 {
					checkPlan(t, tx, queries["source"], args, "provider_role_sources_pkey", []string{"tenant_id", "organization_id", "provider_id"}, tc.examined)
				}
				started := time.Now()
				result := execute(t, tx, queries["source"], args)
				samples[sample] = time.Since(started)
				checkRows(t, result, want)
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			slices.Sort(samples[:])
			t.Logf("seven warm native source samples p50=%s max=%s; acquisition/begin/rollback excluded", samples[3], samples[6])
		})
	}
	for _, tc := range []struct {
		name, tenant, provider, connection, group, version string
		found, active                                      bool
		updated                                            int64
	}{
		{"dense-hit", tenant, "provider", "connection", "history-10000", "7", true, true, 1},
		{"sparse-hit", tenant, "sparse-provider", "connection", "sparse-1", "7", true, true, 1},
		{"inactive-retained", tenant, "provider", "connection", "history-1", "7", true, false, 0},
		{"stale-version", tenant, "provider", "connection", "history-10000", "6", true, true, 0},
		{"group-miss", tenant, "provider", "connection", "missing", "7", false, false, 0},
		{"connection-miss", tenant, "provider", "missing", "history-10000", "7", false, false, 0},
		{"tenant-miss", "org-test-scope", "provider", "connection", "history-10000", "7", false, false, 0},
	} {
		t.Run("grant/"+tc.name, func(t *testing.T) {
			args := []any{tc.tenant, org, tc.provider, tc.connection, tc.group, "engineering", "member"}
			updateArgs := append(slices.Clone(args), tc.version)
			var want [][]string
			var examined float64
			if tc.found {
				examined = 1
				active := "f"
				if tc.active {
					active = "t"
				}
				want = [][]string{{"7", active}}
			}
			var samples [7]time.Duration
			for sample := range samples {
				tx := providerDeletionMeasurementTx(t, f)
				if sample == 0 {
					keys := []string{"tenant_id", "organization_id", "provider_id", "connection_id", "group_id", "team_id", "user_id"}
					checkPlan(t, tx, queries["grant"], args, "directory_team_grants_pkey", keys, examined)
					if _, err := tx.Exec(f.ctx, `SAVEPOINT retirement_plan`); err != nil {
						t.Fatal(err)
					}
					checkPlan(t, tx, queries["retire"], updateArgs, "directory_team_grants_pkey", keys, examined)
					if _, err := tx.Exec(f.ctx, `ROLLBACK TO SAVEPOINT retirement_plan; RELEASE SAVEPOINT retirement_plan`); err != nil {
						t.Fatal(err)
					}
				}
				started := time.Now()
				before := execute(t, tx, queries["grant"], args)
				updated := execute(t, tx, queries["retire"], updateArgs)
				after := execute(t, tx, queries["grant"], args)
				samples[sample] = time.Since(started)
				checkRows(t, before, want)
				if updated.CommandTag.RowsAffected() != tc.updated {
					t.Fatalf("guarded retirement affected %d rows; want %d", updated.CommandTag.RowsAffected(), tc.updated)
				}
				successor := want
				if tc.updated == 1 {
					successor = [][]string{{"8", "f"}}
					if retry := execute(t, tx, queries["retire"], updateArgs); retry.CommandTag.RowsAffected() != 0 {
						t.Fatal("same stale version retired twice")
					}
				}
				checkRows(t, after, successor)
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			slices.Sort(samples[:])
			t.Logf("seven warm grant-lock/update/successor-lock samples p50=%s max=%s; three statements; source locks and credential authority/coordinator checks excluded; every mutation rolled back", samples[3], samples[6])
		})
	}
}
