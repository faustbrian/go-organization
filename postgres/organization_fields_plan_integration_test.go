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
	"github.com/jackc/pgx/v5/pgtype"
)

type organizationFieldsTrace struct {
	mu    sync.Mutex
	sql   string
	args  []any
	calls int
}

func (t *organizationFieldsTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.calls++
	if strings.Contains(q.SQL, "/* organization.fields.read */") {
		t.sql = q.SQL
		t.args = slices.Clone(q.Args)
	}
	return ctx
}
func (*organizationFieldsTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestNativeOrganizationFieldsMaximumAndBoundedQueryPlans(t *testing.T) {
	f := organizationFieldsFixture(t)
	for i := 3; i < 16; i++ {
		f.organizationFields.Schema.Fields = append(f.organizationFields.Schema.Fields, identity.FieldPolicy{Name: fmt.Sprintf("field_%d", i), Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1})
	}
	trace := new(organizationFieldsTrace)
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
	request := organization.OrganizationFieldsCreateRequest{CreateRequest: organization.CreateRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), ID: metadataOrganization, Name: "Example", Slug: "example", CorrelationID: "fields-maximum"}, SchemaVersion: 1}
	for _, field := range f.organizationFields.Schema.Fields {
		value := identity.AttributeValue{Kind: field.Kind, Scalar: identity.AttributeScalar{Kind: field.Kind}}
		if field.Kind == identity.AttributeString {
			value.Scalar.String = "value"
		}
		request.Fields = append(request.Fields, identity.AttributeUpdate{Name: field.Name, Value: value})
	}
	start := time.Now()
	prepared, err := f.service.PrepareCreateFields(f.ctx, request, "127.0.0.1")
	if err != nil {
		t.Fatal("native max16 complete scalar envelope rejected", err)
	}
	if got, err := f.service.Execute(f.ctx, prepared); err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native max16 create failed", err)
	}
	t.Logf("max16 native create prepare+commit=%s", time.Since(start))
	update := organization.OrganizationFieldsUpdateRequest{UpdateRequest: organization.UpdateRequest{Authentication: request.Authentication, CommandID: commandID(t), OrganizationID: request.ID, OrganizationVersion: 1, Name: request.Name, Slug: request.Slug, CorrelationID: "fields-max-update"}, SchemaVersion: 1, Fields: slices.Clone(request.Fields)}
	for i := range update.Fields {
		if update.Fields[i].Value.Kind == identity.AttributeString {
			update.Fields[i].Value.Scalar.String = "updated"
		}
	}
	start = time.Now()
	prepared, err = f.service.PrepareUpdateFields(f.ctx, update, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.service.Execute(f.ctx, prepared); err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native max16 field-only update", err)
	}
	t.Logf("max16 native update prepare+commit=%s", time.Since(start))
	profile, err := f.organizationFields.Profile()
	if err != nil {
		t.Fatal(err)
	}
	// Bounded hot scope reaches the configured 1000-organization ceiling;
	// unrelated rows exercise its point lookup, not writer/admission quotas.
	if _, err := pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) SELECT 'org-test-basic','catalog-'||n,'catalog-'||n,'Fixture','active',1,1,1 FROM generate_series(1,999)n`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(f.ctx, `INSERT INTO organization.field_profiles(tenant_id,organization_id,schema_id,schema_version,fingerprint) SELECT tenant_id,organization_id,$1,$2,$3 FROM organization.organizations WHERE tenant_id='org-test-basic' AND organization_id LIKE 'catalog-%'`, profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(f.ctx, `INSERT INTO organization.field_values(tenant_id,organization_id,ordinal,field_name,kind,text_value,int_value,bool_value) SELECT tenant_id,organization_id,n,CASE n WHEN 1 THEN 'label' WHEN 2 THEN 'enabled' WHEN 3 THEN 'counter' ELSE 'field_'||(n-1) END,CASE n WHEN 2 THEN 'bool' WHEN 3 THEN 'int64' ELSE 'string' END,CASE WHEN n NOT IN(2,3) THEN 'value' END,CASE WHEN n=3 THEN 0 END,CASE WHEN n=2 THEN false END FROM organization.field_profiles CROSS JOIN generate_series(1,16)n WHERE tenant_id='org-test-basic' AND organization_id LIKE 'catalog-%'; ANALYZE organization.field_profiles; ANALYZE organization.field_values`); err != nil {
		t.Fatal(err)
	}
	f.create(t, "org-test-scope") // A genuine current organization with no fields.
	repository, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	readSQL, profileSQL, valueSQL := organizationpg.OrganizationFieldsMeasurementStatements()
	for _, tc := range []struct {
		name, tenant string
		want         int
	}{{"dense-max16", "org-test-basic", 16}, {"no-profile", "org-test-scope", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			for sample := 0; sample < 3; sample++ {
				trace.mu.Lock()
				trace.calls = 0
				trace.sql = ""
				trace.args = nil
				trace.mu.Unlock()
				start := time.Now()
				snapshot, err := repository.ReadOrganizationFields(f.ctx, organization.OrganizationFieldsQuery{Operation: organization.Get, TenantID: identity.TenantID(tc.tenant), ActorID: "owner", OrganizationID: metadataOrganization})
				elapsed := time.Since(start)
				if err != nil || len(snapshot.Values) != tc.want {
					t.Fatal("measured current read changed output", err)
				}
				trace.mu.Lock()
				statement, args, calls := trace.sql, slices.Clone(trace.args), trace.calls
				trace.mu.Unlock()
				if statement != readSQL || len(args) != 2 {
					t.Fatal("actual selected primary query not captured")
				}
				t.Logf("sample%d returned=%d read=%s pgx-calls=%d bindings=%T,%T", sample, len(snapshot.Values), elapsed, calls, args[0], args[1])
				measureFieldsStatement(t, f, statement, args)
			}
		})
	}
	measureFieldsStatement(t, f, profileSQL, []any{"org-test-basic", string(metadataOrganization), profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]})
	measureFieldsStatement(t, f, profileSQL, []any{"org-test-scope", string(metadataOrganization), profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]})
	for i, value := range request.Fields[:3] {
		args, err := organizationpg.OrganizationFieldsMeasurementArguments("org-test-basic", string(metadataOrganization), int16(i+1), value)
		if err != nil {
			t.Fatal(err)
		}
		measureFieldsStatement(t, f, valueSQL, args)
	}
	insertArgs, err := organizationpg.OrganizationFieldsMeasurementArguments("org-test-scope", string(metadataOrganization), 1, request.Fields[0])
	if err != nil {
		t.Fatal(err)
	}
	measureFieldsStatement(t, f, valueSQL, insertArgs)
	var server, columns, indexes string
	var profiles, values int
	if err := pool.Raw().QueryRow(f.ctx, `SELECT current_setting('server_version'),(SELECT count(*) FROM organization.field_profiles),(SELECT count(*) FROM organization.field_values)`).Scan(&server, &profiles, &values); err != nil || profiles != 1000 || values != 16000 {
		t.Fatal("controlled query cohort mismatch", err, profiles, values)
	}
	if err := pool.Raw().QueryRow(f.ctx, `SELECT string_agg(attname||':'||format_type(atttypid,atttypmod),',' ORDER BY attnum) FROM pg_attribute WHERE attrelid='organization.field_values'::regclass AND attnum>0 AND NOT attisdropped`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if err := pool.Raw().QueryRow(f.ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='organization' AND tablename IN('field_profiles','field_values')`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("PG%s profiles=%d scalars=%d actual installed columns=%s indexes=%s; analyzed fixture,warm local cache,no concurrent load,no production-scale claim", server, profiles, values, columns, indexes)
}

func measureFieldsStatement(t *testing.T, f *orgFixture, statement string, args []any) {
	t.Helper()
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	description, err := connection.Conn().Prepare(f.ctx, fmt.Sprintf("organization_fields_%d", len(statement)), statement)
	connection.Release()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, profileSQL, valueSQL := organizationpg.OrganizationFieldsMeasurementStatements()
	if statement == valueSQL && args[0] == "org-test-scope" {
		// Mirror the native first-write ordering in this rolled-back sample.
		profile, err := f.organizationFields.Profile()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, profileSQL, args[0], args[1], profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]); err != nil {
			_ = tx.Rollback(f.ctx)
			t.Fatal(err)
		}
	}
	// Work sends primitive OIDs and binary values without inferred directory
	// domain OIDs. Reproduce that exact wire profile for these selected scalars.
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
		err = fmt.Errorf("unexpected native measurement result")
	}
	rollbackErr := tx.Rollback(f.ctx)
	if err != nil || rollbackErr != nil {
		t.Fatal("bounded plan measurement/rollback", err, rollbackErr)
	}
	var plans []struct {
		Plan          organizationFieldsMeasuredPlan
		ExecutionTime float64 `json:"Execution Time"`
	}
	if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
		t.Fatal("decode actual field query plan")
	}
	kinds := make([]string, len(args))
	for i, arg := range args {
		kinds[i] = fmt.Sprintf("%T", arg)
	}
	t.Logf("statement=%s arg-types=%v Work-OIDs=%v inferred-OIDs=%v execution=%.3fms plan=%s", strings.Fields(statement)[0], kinds, oids, description.ParamOIDs, plans[0].ExecutionTime, plans[0].Plan.summary())
}

func organizationFieldsMeasurementWire(args []any) ([][]byte, []uint32, []int16, error) {
	codecs := pgtype.NewMap()
	encoded := make([][]byte, len(args))
	oids := make([]uint32, len(args))
	formats := make([]int16, len(args))
	for i, value := range args {
		if value == nil {
			continue
		}
		switch value.(type) {
		case string:
			oids[i] = pgtype.TextOID
		case []byte:
			oids[i] = pgtype.ByteaOID
		case int16:
			oids[i] = pgtype.Int2OID
		case int64:
			oids[i] = pgtype.Int8OID
		case bool:
			oids[i] = pgtype.BoolOID
		default:
			return nil, nil, nil, fmt.Errorf("unsupported measurement scalar %T", value)
		}
		formats[i] = pgtype.BinaryFormatCode
		var err error
		encoded[i], err = codecs.Encode(oids[i], formats[i], value, make([]byte, 0))
		if err != nil {
			return nil, nil, nil, err
		}
	}
	return encoded, oids, formats, nil
}

type organizationFieldsMeasuredPlan struct {
	Kind     string                           `json:"Node Type"`
	Relation string                           `json:"Relation Name"`
	Index    string                           `json:"Index Name"`
	Rows     float64                          `json:"Actual Rows"`
	Loops    float64                          `json:"Actual Loops"`
	Filtered float64                          `json:"Rows Removed by Filter"`
	Hits     uint64                           `json:"Shared Hit Blocks"`
	Reads    uint64                           `json:"Shared Read Blocks"`
	Plans    []organizationFieldsMeasuredPlan `json:"Plans"`
}

func (n organizationFieldsMeasuredPlan) summary() string {
	parts := []string{fmt.Sprintf("%s[%s/%s] rows=%.0f loops=%.0f filtered=%.0f hit=%d read=%d", n.Kind, n.Relation, n.Index, n.Rows, n.Loops, n.Filtered, n.Hits, n.Reads)}
	for _, child := range n.Plans {
		parts = append(parts, child.summary())
	}
	return strings.Join(parts, "; ")
}
