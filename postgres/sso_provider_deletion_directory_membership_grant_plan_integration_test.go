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

// Synthetic native-schema, warm serial measurements bound the source and
// contribution statements, not production contention or the SSO owner's fences.
// Every measured lock and mutation is released by rollback.
func TestSSOProviderDeletionDirectoryMembershipGrantRepresentativePlans(t *testing.T) {
	f, owner := membershipGrantRetirementFixture(t)
	const tenant = "org-test-basic"
	org := string(metadataOrganization)
	for _, query := range []string{
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active)
SELECT $1,$2,'noise-'||n,2,3,true FROM generate_series(1,4096) n`,
		`INSERT INTO organization.directory_membership_grants
 (tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
SELECT $1,$2,'member',1,'provider','dense-'||n,'dense-resource-'||n,7,n=10000
FROM generate_series(1,20000) n`,
		`INSERT INTO organization.directory_membership_grants
 (tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
SELECT $1,$2,'member',incarnation,'provider','dense-'||n,'old-resource-'||n,5,true
FROM generate_series(2,3) incarnation CROSS JOIN generate_series(1,3000) n`,
		`INSERT INTO organization.directory_membership_grants
 (tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
SELECT $1,$2,'member',1,CASE WHEN n=1 THEN 'sparse-provider' ELSE 'noise-'||n END,'connection','sparse-resource-'||n,7,true
FROM generate_series(1,128) n`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, query, tenant, org); err != nil {
			t.Fatal("populate native membership-retirement skew", err)
		}
	}
	cascade, err := base64.RawURLEncoding.DecodeString(string(owner.scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, tenant, org, "sparse-provider", "2", "3", cascade); err != nil {
		t.Fatal("sparse deletion source", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE organization.provider_role_sources; ANALYZE organization.directory_membership_grants`); err != nil {
		t.Fatal(err)
	}
	var engine, columns, indexes string
	var sources, grants, active, historical int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version(),
(SELECT string_agg(table_name||'.'||column_name||'='||coalesce(domain_schema||'.'||domain_name,udt_schema||'.'||udt_name),', ' ORDER BY table_name,ordinal_position)
 FROM information_schema.columns WHERE table_schema='organization' AND table_name IN ('provider_role_sources','directory_membership_grants')),
(SELECT string_agg(indexname||': '||indexdef,E'\n' ORDER BY indexname) FROM pg_indexes
 WHERE schemaname='organization' AND tablename IN ('provider_role_sources','directory_membership_grants')),
(SELECT count(*) FROM organization.provider_role_sources),
(SELECT count(*) FROM organization.directory_membership_grants),
(SELECT count(*) FROM organization.directory_membership_grants WHERE active),
(SELECT count(*) FROM organization.directory_membership_grants WHERE member_version<>1)`).Scan(&engine, &columns, &indexes, &sources, &grants, &active, &historical); err != nil {
		t.Fatal("describe native membership-retirement context", err)
	}
	if sources != 4100 || grants != 26131 || active != 6132 || historical != 6000 {
		t.Fatalf("unexpected membership-retirement distribution: sources=%d grants=%d active=%d historical=%d", sources, grants, active, historical)
	}
	t.Logf("isolated %s; sources=%d grants=%d active=%d historical=%d; selected provider has 20000 current-incarnation synthetic connections with one active and 6000 active noncurrent rows sharing current keys; 128 sparse providers have one synthetic current contribution each; exact independent active provider/contribution retained; normal planner, warm serial samples, no concurrent load; columns=%s; indexes=%s", engine, sources, grants, active, historical, columns, indexes)
	queries := organizationpg.SSOProviderDirectoryMembershipGrantRetirementTestSQL
	for _, name := range []string{"source", "survivor-source", "contribution", "retire", "final-contribution", "owner"} {
		if queries[name] == "" {
			t.Fatal("missing actual membership-retirement SQL", name)
		}
		t.Logf("actual %s SQL=%s", name, queries[name])
	}
	// Canonical owner locking is already measured in the populated directory
	// membership fixture. Reuse that proof only while the statement is identical.
	if queries["owner"] != organizationpg.DirectoryMembershipPlanSQL()["owner"] {
		t.Fatal("membership retirement changed the previously measured canonical owner lock")
	}
	// Native Work uses fresh codecs with explicit scalar OIDs and binary formats,
	// not pgx statement-inferred numeric/domain types. Version strings remain text;
	// the mutation's active flag is the native bool $9, not a text approximation.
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
			case bool:
				oids[i] = pgtype.BoolOID
			default:
				t.Fatalf("nonnative binding %d: %T", i+1, arg)
			}
			formats[i] = pgtype.BinaryFormatCode
			var err error
			values[i], err = codecs.Encode(oids[i], formats[i], arg, make([]byte, 0))
			if err != nil {
				t.Fatal("encode native Work binding", err)
			}
		}
		result := tx.Conn().PgConn().ExecParams(f.ctx, query, values, oids, formats, nil).Read()
		if result.Err != nil {
			t.Fatal("native membership-retirement query", result.Err)
		}
		return result
	}
	checkPlan := func(t *testing.T, tx pgx.Tx, query string, args []any, index string, keys []string, examined float64) {
		t.Helper()
		result := execute(t, tx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query, args)
		if len(result.Rows) != 1 || len(result.Rows[0]) != 1 {
			t.Fatal("missing native membership-retirement plan")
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
			t.Fatal("decode membership-retirement plan", err)
		}
		if err := json.Unmarshal(wire, &access); err != nil || len(access) != 1 {
			t.Fatal("decode membership-retirement index conditions", err)
		}
		plan := report[0].Plan
		exactAccess := access[0].Plan.exactIndex(index, keys)
		if query == queries["retire"] && examined == 0 && !exactAccess {
			// An empty incarnation may choose the partial active index; it
			// still has to examine zero tuples. Populated hits require the PK.
			exactAccess = access[0].Plan.exactIndex("organization_directory_membership_active", keys[:4])
		}
		if plan.examined() != examined || !exactAccess || strings.Contains(string(wire), `"Node Type": "Seq Scan"`) {
			t.Fatalf("membership retirement lost exact indexed work bound (want examined %.0f): %s", examined, wire)
		}
		t.Logf("native Go strings use OID 25, []byte OID 17, bool OID 16; all binary format; bindings=%v; examined=%.0f buffers=%d server=%.3fms; plan=%s", args, plan.examined(), plan.Hits+plan.Reads, report[0].MS, wire)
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
			t.Fatalf("native membership-retirement rows=%v; want %v", got, want)
		}
	}
	sourceKeys := []string{"tenant_id", "organization_id", "provider_id"}
	contributionKeys := []string{"tenant_id", "organization_id", "user_id", "member_version", "provider_id", "connection_id"}
	for _, tc := range []struct {
		name, query, tenant, org, provider string
		cascade                            []byte
		found                              bool
		examined                           float64
	}{
		{"dense-deletion", "source", tenant, org, "provider", cascade, true, 1},
		{"sparse-deletion", "source", tenant, org, "sparse-provider", cascade, true, 1},
		{"foreign-cascade", "source", tenant, org, "provider", bytes.Repeat([]byte{2}, 16), false, 1},
		{"active-not-deleted", "source", tenant, org, "noise-1", cascade, false, 1},
		{"disabled-without-tombstone", "source", tenant, org, "disabled", cascade, false, 1},
		{"deleted-provider-miss", "source", tenant, org, "missing", cascade, false, 0},
		{"deleted-tenant-miss", "source", "org-test-scope", org, "provider", cascade, false, 0},
		{"deleted-organization-miss", "source", tenant, "missing", "provider", cascade, false, 0},
		{"independent-active", "survivor-source", tenant, org, "independent", nil, true, 1},
		{"sparse-active", "survivor-source", tenant, org, "noise-1", nil, true, 1},
		{"deleted-not-surviving", "survivor-source", tenant, org, "provider", nil, false, 1},
		{"disabled-not-surviving", "survivor-source", tenant, org, "disabled", nil, false, 1},
		{"surviving-provider-miss", "survivor-source", tenant, org, "missing", nil, false, 0},
		{"surviving-tenant-miss", "survivor-source", "org-test-scope", org, "independent", nil, false, 0},
	} {
		t.Run("source/"+tc.name, func(t *testing.T) {
			args := []any{tc.tenant, tc.org, tc.provider}
			if tc.query == "source" {
				args = append(args, tc.cascade)
			}
			var want [][]string
			if tc.found {
				want = [][]string{{"2", "3"}}
			}
			var samples [7]time.Duration
			for sample := range samples {
				tx := providerDeletionMeasurementTx(t, f)
				if sample == 0 {
					checkPlan(t, tx, queries[tc.query], args, "provider_role_sources_pkey", sourceKeys, tc.examined)
				}
				started := time.Now()
				result := execute(t, tx, queries[tc.query], args)
				samples[sample] = time.Since(started)
				checkRows(t, result, want)
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			slices.Sort(samples[:])
			t.Logf("seven warm native %s samples p50=%s max=%s; acquisition/begin/rollback excluded", tc.query, samples[3], samples[6])
		})
	}
	for _, tc := range []struct {
		name, tenant, org, user, incarnation, provider, connection, resource, version, next string
		want                                                                                [][]string
		updated                                                                             int64
	}{
		{"dense-hit", tenant, org, "member", "1", "provider", "dense-10000", "dense-resource-10000", "7", "8", [][]string{{"dense-resource-10000", "7", "t"}}, 1},
		{"sparse-hit", tenant, org, "member", "1", "sparse-provider", "connection", "sparse-resource-1", "7", "8", [][]string{{"sparse-resource-1", "7", "t"}}, 1},
		{"baseline-hit", tenant, org, "member", "1", "provider", "connection", "resource", "7", "8", [][]string{{"resource", "7", "t"}}, 1},
		{"retained-noncurrent-hit", tenant, org, "member", "2", "provider", "dense-1000", "old-resource-1000", "5", "6", [][]string{{"old-resource-1000", "5", "t"}}, 1},
		{"retained-noncurrent-miss", tenant, org, "member", "2", "provider", "missing", "old-resource-1000", "5", "6", nil, 0},
		{"inactive-retained", tenant, org, "member", "1", "provider", "dense-1", "dense-resource-1", "7", "8", [][]string{{"dense-resource-1", "7", "f"}}, 0},
		{"stale-version", tenant, org, "member", "1", "provider", "dense-10000", "dense-resource-10000", "6", "7", [][]string{{"dense-resource-10000", "7", "t"}}, 0},
		{"foreign-resource", tenant, org, "member", "1", "provider", "dense-10000", "wrong-resource", "7", "8", [][]string{{"dense-resource-10000", "7", "t"}}, 0},
		{"incarnation-miss", tenant, org, "member", "4", "provider", "dense-1000", "dense-resource-1000", "7", "8", nil, 0},
		{"connection-miss", tenant, org, "member", "1", "provider", "missing", "dense-resource-10000", "7", "8", nil, 0},
		{"provider-miss", tenant, org, "member", "1", "missing", "dense-10000", "dense-resource-10000", "7", "8", nil, 0},
		{"user-miss", tenant, org, "missing", "1", "provider", "dense-10000", "dense-resource-10000", "7", "8", nil, 0},
		{"organization-miss", tenant, "missing", "member", "1", "provider", "dense-10000", "dense-resource-10000", "7", "8", nil, 0},
		{"tenant-miss", "org-test-scope", org, "member", "1", "provider", "dense-10000", "dense-resource-10000", "7", "8", nil, 0},
	} {
		t.Run("contribution/"+tc.name, func(t *testing.T) {
			args := []any{tc.tenant, tc.org, tc.user, tc.incarnation, tc.provider, tc.connection}
			updateArgs := append(slices.Clone(args), tc.resource, tc.next, false, tc.version)
			var examined float64
			if len(tc.want) != 0 {
				examined = 1
			}
			var samples [7]time.Duration
			for sample := range samples {
				tx := providerDeletionMeasurementTx(t, f)
				if sample == 0 {
					checkPlan(t, tx, queries["contribution"], args, "directory_membership_grants_pkey", contributionKeys, examined)
					checkPlan(t, tx, queries["final-contribution"], args, "directory_membership_grants_pkey", contributionKeys, examined)
					if _, err := tx.Exec(f.ctx, `SAVEPOINT membership_retirement_plan`); err != nil {
						t.Fatal(err)
					}
					checkPlan(t, tx, queries["retire"], updateArgs, "directory_membership_grants_pkey", contributionKeys, examined)
					if _, err := tx.Exec(f.ctx, `ROLLBACK TO SAVEPOINT membership_retirement_plan; RELEASE SAVEPOINT membership_retirement_plan`); err != nil {
						t.Fatal(err)
					}
				}
				started := time.Now()
				before := execute(t, tx, queries["contribution"], args)
				updated := execute(t, tx, queries["retire"], updateArgs)
				after := execute(t, tx, queries["final-contribution"], args)
				samples[sample] = time.Since(started)
				checkRows(t, before, tc.want)
				if updated.CommandTag.RowsAffected() != tc.updated {
					t.Fatalf("guarded retirement affected %d rows; want %d", updated.CommandTag.RowsAffected(), tc.updated)
				}
				successor := tc.want
				if tc.updated == 1 {
					successor = [][]string{{tc.resource, tc.next, "f"}}
					if retry := execute(t, tx, queries["retire"], updateArgs); retry.CommandTag.RowsAffected() != 0 {
						t.Fatal("same stale version retired twice")
					}
				}
				checkRows(t, after, successor)
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			tx := providerDeletionMeasurementTx(t, f)
			checkRows(t, execute(t, tx, queries["final-contribution"], args), tc.want)
			if err := tx.Rollback(f.ctx); err != nil {
				t.Fatal(err)
			}
			slices.Sort(samples[:])
			t.Logf("seven warm contribution-lock/update/final-read samples p50=%s max=%s; three statements; no effective membership or SSO-owner admission measured; exact original row restored after rollback", samples[3], samples[6])
		})
	}
	peerArgs := []any{tenant, org, "member", "1", "independent", "peer-connection"}
	peerWant := [][]string{{"peer-resource", "9", "t"}}
	for _, tc := range []struct {
		name, resource, version string
		args                    []any
		want                    [][]string
		matches                 bool
	}{
		{"exact-active", "peer-resource", "9", peerArgs, peerWant, true},
		{"stale-version", "peer-resource", "8", peerArgs, peerWant, false},
		{"foreign-resource", "other-resource", "9", peerArgs, peerWant, false},
		{"connection-miss", "peer-resource", "9", []any{tenant, org, "member", "1", "independent", "missing"}, nil, false},
		{"incarnation-miss", "peer-resource", "9", []any{tenant, org, "member", "2", "independent", "peer-connection"}, nil, false},
	} {
		t.Run("surviving-contribution/"+tc.name, func(t *testing.T) {
			var examined float64
			if len(tc.want) != 0 {
				examined = 1
			}
			var samples [7]time.Duration
			for sample := range samples {
				tx := providerDeletionMeasurementTx(t, f)
				if sample == 0 {
					checkPlan(t, tx, queries["contribution"], tc.args, "directory_membership_grants_pkey", contributionKeys, examined)
				}
				started := time.Now()
				result := execute(t, tx, queries["contribution"], tc.args)
				samples[sample] = time.Since(started)
				checkRows(t, result, tc.want)
				matches := len(result.Rows) == 1 && len(result.Rows[0]) == 3 && string(result.Rows[0][0]) == tc.resource && string(result.Rows[0][1]) == tc.version && string(result.Rows[0][2]) == "t"
				if matches != tc.matches {
					t.Fatal("surviving contribution did not retain exact resource/version/activity")
				}
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			slices.Sort(samples[:])
			t.Logf("seven warm exact surviving contribution samples p50=%s max=%s; stale expectations are checked against returned locked facts, not SQL absence", samples[3], samples[6])
		})
	}
	for _, tc := range []struct {
		name, provider, connection, resource string
	}{
		{"dense", "provider", "dense-10000", "dense-resource-10000"},
		{"sparse", "sparse-provider", "connection", "sparse-resource-1"},
	} {
		t.Run("source-and-contribution-slice/"+tc.name, func(t *testing.T) {
			sourceArgs := []any{tenant, org, tc.provider, cascade}
			peerSourceArgs := []any{tenant, org, "independent"}
			args := []any{tenant, org, "member", "1", tc.provider, tc.connection}
			updateArgs := append(slices.Clone(args), tc.resource, "8", false, "7")
			var samples [7]time.Duration
			for sample := range samples {
				tx := providerDeletionMeasurementTx(t, f)
				started := time.Now()
				results := []*pgconn.Result{
					execute(t, tx, queries["source"], sourceArgs),
					execute(t, tx, queries["survivor-source"], peerSourceArgs),
					execute(t, tx, queries["contribution"], peerArgs),
					execute(t, tx, queries["contribution"], args),
					execute(t, tx, queries["retire"], updateArgs),
					execute(t, tx, queries["source"], sourceArgs),
					execute(t, tx, queries["survivor-source"], peerSourceArgs),
					execute(t, tx, queries["contribution"], peerArgs),
					execute(t, tx, queries["final-contribution"], args),
				}
				samples[sample] = time.Since(started)
				for _, i := range []int{0, 1, 5, 6} {
					checkRows(t, results[i], [][]string{{"2", "3"}})
				}
				for _, i := range []int{2, 7} {
					checkRows(t, results[i], peerWant)
				}
				checkRows(t, results[3], [][]string{{tc.resource, "7", "t"}})
				if results[4].CommandTag.RowsAffected() != 1 {
					t.Fatal("combined source/contribution slice did not retire exactly one selected row")
				}
				checkRows(t, results[8], [][]string{{tc.resource, "8", "f"}})
				if err := tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			slices.Sort(samples[:])
			t.Logf("seven warm nine-statement source/survivor/selected mutation/final recheck samples p50=%s max=%s; excludes tenant/organization/member/credential/subject-authority and SSO-owner/coordinator work; all measured mutations rolled back", samples[3], samples[6])
		})
	}
}
