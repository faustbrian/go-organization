//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

type teamFieldsTrace struct {
	mu    sync.Mutex
	sql   string
	args  []any
	calls int
}

func (t *teamFieldsTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls++
	if strings.Contains(q.SQL, "/* organization.team-fields.read */") {
		t.sql = q.SQL
		t.args = slices.Clone(q.Args)
	}
	return ctx
}
func (*teamFieldsTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestNativeTeamFieldsMaximumAndBoundedQueryPlans(t *testing.T) {
	f := teamFieldsFixture(t)
	f.teamFields.Schema.Fields = f.teamFields.Schema.Fields[:3]
	for i := 3; i < 16; i++ {
		f.teamFields.Schema.Fields = append(f.teamFields.Schema.Fields, identity.FieldPolicy{Name: fmt.Sprintf("field_%d", i), Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1})
	}
	trace := new(teamFieldsTrace)
	pool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 2, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database, c.ConnConfig.Tracer = f.database, trace
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	f.pool = pool
	f.compose(t)
	f.create(t, "org-test-basic")
	request := teamFieldsCreateRequest(t, f, 1)
	request.Fields = nil
	for _, field := range f.teamFields.Schema.Fields {
		value := identity.AttributeValue{Kind: field.Kind, Scalar: identity.AttributeScalar{Kind: field.Kind}}
		if field.Kind == identity.AttributeString {
			value.Scalar.String = "value"
		}
		request.Fields = append(request.Fields, identity.AttributeUpdate{Name: field.Name, Value: value})
	}
	start := time.Now()
	created, err := slugNativeOperationService(t, f.service).CreateTeamFields(f.ctx, request, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native max16 original-key create", err)
	}
	t.Logf("max16 original-key create admission+commit=%s", time.Since(start))
	updates := slices.Clone(request.Fields)
	for i := range updates {
		if updates[i].Value.Kind == identity.AttributeString {
			updates[i].Value.Scalar.String = "updated"
		}
	}
	start = time.Now()
	updated, err := slugNativeOperationService(t, f.service).UpdateTeamFields(f.ctx, organization.TeamFieldsUpdateOperationRequest{UpdateTeamOperationRequest: organization.UpdateTeamOperationRequest{Authentication: request.Authentication, IdempotencyKey: teamFieldsKey(t, "team-fields-max-update"), OrganizationID: request.OrganizationID, TeamID: request.TeamID, OrganizationVersion: 2, TeamVersion: 1, Name: request.Name, CorrelationID: "max-update"}, SchemaVersion: 1, Fields: updates}, "127.0.0.1")
	if err != nil || updated.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native max16 original-key field-only update", err)
	}
	t.Logf("max16 original-key update admission+commit=%s", time.Since(start))
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "no-profile", 3))
	committedTeam(t, f, createTeam(t, f, "org-test-basic", "sparse", 4))
	profile, err := f.teamFields.Profile()
	if err != nil {
		t.Fatal(err)
	}
	// Hot scope reaches its selected 1000-team bound; fields remain bounded16.
	if _, err := pool.Raw().Exec(f.ctx, `INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) SELECT 'org-test-basic',$1,'catalog-'||n,'Fixture',1 FROM generate_series(1,997)n`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(f.ctx, `INSERT INTO organization.team_field_profiles(tenant_id,organization_id,team_id,schema_id,schema_version,fingerprint) SELECT tenant_id,organization_id,team_id,$1,$2,$3 FROM organization.teams WHERE team_id LIKE 'catalog-%' OR team_id='sparse'`, profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(f.ctx, `INSERT INTO organization.team_field_values(tenant_id,organization_id,team_id,ordinal,field_name,kind,text_value,int_value,bool_value) SELECT tenant_id,organization_id,team_id,n,CASE n WHEN 1 THEN 'label' WHEN 2 THEN 'enabled' WHEN 3 THEN 'counter' ELSE 'field_'||(n-1) END,CASE n WHEN 2 THEN 'bool' WHEN 3 THEN 'int64' ELSE 'string' END,CASE WHEN n NOT IN(2,3) THEN 'value' END,CASE WHEN n=3 THEN 0 END,CASE WHEN n=2 THEN false END FROM organization.team_field_profiles CROSS JOIN generate_series(1,16)n WHERE team_id LIKE 'catalog-%'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(f.ctx, `INSERT INTO organization.team_field_values(tenant_id,organization_id,team_id,ordinal,field_name,kind,text_value) VALUES('org-test-basic',$1,'sparse',1,'label','string','sparse')`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(f.ctx, `ANALYZE organization.team_field_profiles; ANALYZE organization.team_field_values`); err != nil {
		t.Fatal(err)
	}
	repository, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	readSQL, profileSQL, valueSQL := organizationpg.TeamFieldsMeasurementStatements()
	for _, tc := range []struct {
		name, team string
		want       int
	}{{"dense-max16", "engineering", 16}, {"sparse", "sparse", 1}, {"no-profile", "no-profile", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			for sample := 0; sample < 3; sample++ {
				trace.mu.Lock()
				trace.calls, trace.sql, trace.args = 0, "", nil
				trace.mu.Unlock()
				start := time.Now()
				snapshot, err := repository.ReadTeamFields(f.ctx, organization.TeamFieldsQuery{Operation: organization.GetTeam, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: metadataOrganization, TeamID: organization.ID(tc.team)})
				elapsed := time.Since(start)
				if err != nil || len(snapshot.Values) != tc.want {
					t.Fatal("measured owner read changed result", err)
				}
				trace.mu.Lock()
				statement, args, calls := trace.sql, slices.Clone(trace.args), trace.calls
				trace.mu.Unlock()
				if statement != readSQL || len(args) != 3 {
					t.Fatal("actual typed read not captured")
				}
				t.Logf("sample%d returned=%d read=%s pgx-calls=%d bindings=%T,%T,%T", sample, len(snapshot.Values), elapsed, calls, args[0], args[1], args[2])
				measureTeamFieldsStatement(t, f, statement, args)
			}
		})
	}
	measureTeamFieldsStatement(t, f, profileSQL, []any{"org-test-basic", string(metadataOrganization), "engineering", profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]})
	measureTeamFieldsStatement(t, f, profileSQL, []any{"org-test-basic", string(metadataOrganization), "no-profile", profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]})
	for i, value := range request.Fields[:3] {
		args, err := organizationpg.TeamFieldsMeasurementArguments("org-test-basic", string(metadataOrganization), "engineering", int16(i+1), value)
		if err != nil {
			t.Fatal(err)
		}
		measureTeamFieldsStatement(t, f, valueSQL, args)
	}
	args, err := organizationpg.TeamFieldsMeasurementArguments("org-test-basic", string(metadataOrganization), "no-profile", 1, request.Fields[0])
	if err != nil {
		t.Fatal(err)
	}
	measureTeamFieldsStatement(t, f, valueSQL, args)
	var server, columns, indexes string
	var teams, profiles, values int
	if err := pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),(SELECT count(*) FROM organization.teams),(SELECT count(*) FROM organization.team_field_profiles),(SELECT count(*) FROM organization.team_field_values)`).Scan(&server, &teams, &profiles, &values); err != nil || teams != 1000 || profiles != 999 || values != 15969 {
		t.Fatal("bounded cohort mismatch", err, teams, profiles, values)
	}
	if err := pool.Raw().QueryRow(f.ctx, `SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='organization.team_field_values'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(f.ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename IN('team_field_profiles','team_field_values')`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PG%s teams=%d profiles=%d scalars=%d columns=%s indexes=%s; analyzed isolated warm fixture,no concurrent load,no production-scale claim", server, teams, profiles, values, columns, indexes)
}

func measureTeamFieldsStatement(t *testing.T, f *orgFixture, statement string, args []any) {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, profileSQL, valueSQL := organizationpg.TeamFieldsMeasurementStatements()
	if statement == valueSQL && args[2] == "no-profile" {
		profile, err := f.teamFields.Profile()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, profileSQL, args[0], args[1], args[2], profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]); err != nil {
			_ = tx.Rollback(f.ctx)
			t.Fatal(err)
		}
	}
	encoded, oids, formats, err := organizationFieldsMeasurementWire(args)
	if err != nil {
		_ = tx.Rollback(f.ctx)
		t.Fatal(err)
	}
	result := tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+statement, encoded, oids, formats, []int16{0}).Read()
	err = result.Err
	var wire []byte
	if err == nil && len(result.Rows) == 1 && len(result.Rows[0]) == 1 {
		wire = result.Rows[0][0]
	} else if err == nil {
		err = fmt.Errorf("unexpected measured plan shape")
	}
	rollbackErr := tx.Rollback(f.ctx)
	if err != nil || rollbackErr != nil {
		t.Fatal("exact Work-OID plan/rollback", err, rollbackErr)
	}
	var plans []struct {
		Plan          organizationFieldsMeasuredPlan
		ExecutionTime float64 `json:"Execution Time"`
	}
	if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
		t.Fatal("decode actual plan")
	}
	kinds := make([]string, len(args))
	for i, arg := range args {
		kinds[i] = fmt.Sprintf("%T", arg)
	}
	t.Logf("statement=%s types=%v Work-OIDs=%v execution=%.3fms plan=%s", strings.Fields(statement)[0], kinds, oids, plans[0].ExecutionTime, plans[0].Plan.summary())
}
