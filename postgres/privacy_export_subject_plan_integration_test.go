//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type privacySubjectPlanNode struct {
	Relation string                   `json:"Relation Name"`
	Rows     float64                  `json:"Actual Rows"`
	Loops    float64                  `json:"Actual Loops"`
	Filtered float64                  `json:"Rows Removed by Filter"`
	Rechecks float64                  `json:"Rows Removed by Index Recheck"`
	Plans    []privacySubjectPlanNode `json:"Plans"`
}

func privacySubjectMetadataRows(node privacySubjectPlanNode) float64 {
	var examined float64
	if node.Relation == "organizations" {
		examined = (node.Rows + node.Filtered + node.Rechecks) * node.Loops
	}
	for _, child := range node.Plans {
		examined += privacySubjectMetadataRows(child)
	}
	return examined
}

func TestPrivacyExportSubjectActualBoundPlans(t *testing.T) {
	f := newOrgFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.tenant_locks(tenant_id) VALUES('org-test-basic'),('org-test-scope')`); err != nil {
		t.Fatal(err)
	}
	seedMembershipSubjectPlanRows(t, f)
	installPrivacySubject(t, f)
	query := privacySubjectQuery(t, f)
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	description, err := connection.Conn().Prepare(f.ctx, "privacy_subject_actual_read", query)
	if err != nil || len(description.ParamOIDs) != 4 {
		t.Fatal("cannot describe actual data/frontier statement", err)
	}
	catalogDescription, err := connection.Conn().Prepare(f.ctx, "privacy_subject_actual_catalog", organizationpg.PrivacyExportSubjectCatalogForTest)
	if err != nil || len(catalogDescription.ParamOIDs) != 0 {
		t.Fatal("cannot describe the actual catalog guard", err)
	}
	var catalogPlan []byte
	if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+organizationpg.PrivacyExportSubjectCatalogForTest).Scan(&catalogPlan); err != nil {
		t.Fatal(err)
	}
	t.Logf("actual catalog guard zero bindings plan=%s", catalogPlan)
	config := organizationpg.PrivacyExportSubjectConfig{MaximumMemberships: 512, MaximumBytes: 512 << 10}
	for _, selected := range []struct {
		tenant, subject string
		rows            int
		unavailable     bool
	}{{"org-test-basic", "second", 3, false}, {"org-test-basic", "member", 320, false}, {"org-test-scope", "member", 256, false}, {"org-test-basic", "outsider", 0, false}, {"org-test-basic", "owner", 0, true}} {
		args := []any{selected.tenant, selected.subject, nil, int32(config.MaximumMemberships + 1)}
		var content []byte
		var samples [3]time.Duration
		for i := range samples {
			started := time.Now()
			catalogRows, err := connection.Query(f.ctx, organizationpg.PrivacyExportSubjectCatalogForTest)
			if err != nil {
				t.Fatal(err)
			}
			actualQuery, err := organizationpg.PrivacyExportSubjectQueryForTest(catalogRows)
			if err != nil || actualQuery != query {
				t.Fatal("the actual catalog-to-read shape changed", err)
			}
			rows, err := connection.Query(f.ctx, actualQuery, args...)
			if err != nil {
				t.Fatal(err)
			}
			position, body, err := organizationpg.PrivacyExportSubjectReadForTest(rows, config)
			samples[i] = time.Since(started)
			if selected.unavailable {
				if err == nil || position != 0 || body != nil {
					t.Fatal("dense over-limit partition escaped its bounded page")
				}
				continue
			}
			if err != nil || position == 0 || i > 0 && !bytes.Equal(content, body) {
				t.Fatal("actual scoped data/frontier/encoder result changed", err)
			}
			content = body
		}
		var records []json.RawMessage
		if len(content) != 0 && json.Unmarshal(content, &records) != nil || len(records) != 2*selected.rows {
			t.Fatal("actual portable data count differs from the native subject partition")
		}
		var plan []byte
		if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query, args...).Scan(&plan); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(plan, []byte(`"Index Name": "organization_membership_subject"`)) {
			t.Fatal("normal planner missed the authenticated all-state subject index", string(plan))
		}
		t.Logf("actual scope=(%s,%s) membership_cap=%d page_cap=%d memberships=%d unavailable=%v fragment_bytes=%d native args=(string,string,nil,int32) OIDs=%v catalog+data+transfer+canonical warm=%v plan=%s", selected.tenant, selected.subject, config.MaximumMemberships, config.MaximumMemberships+1, selected.rows, selected.unavailable, len(content), description.ParamOIDs, samples, plan)
		var decoded []struct{ Plan privacySubjectPlanNode }
		if err := json.Unmarshal(plan, &decoded); err != nil || len(decoded) != 1 {
			t.Fatal("cannot inspect actual metadata-side examined work", err)
		}
		maximumMetadata := selected.rows
		if selected.unavailable {
			maximumMetadata = int(config.MaximumMemberships + 1)
		}
		if examined := privacySubjectMetadataRows(decoded[0].Plan); examined > float64(maximumMetadata) {
			t.Fatalf("metadata side examined %.0f native organization rows for a selected page of at most %d", examined, maximumMetadata)
		}
	}
}
