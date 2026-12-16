//go:build integration

package postgres_test

import (
	"bytes"
	"strconv"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

var subjectReaderConfig = organizationpg.PrivacyExportSubjectConfig{MaximumMemberships: 128, MaximumBytes: 64 << 10}

func installPrivacySubject(t *testing.T, f *orgFixture) {
	t.Helper()
	history := append(migrationList(nil), f.history...)
	for _, source := range []migrations.Source{organizationpg.PrivacyExportVisibilityMigrationSource{Version: 12000}, organizationpg.MembershipSubjectIndexMigrationSource{Version: 12001}} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, steps...)
	}
	cfg, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Database = f.database
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(history, backend)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("authentic subject-reader prerequisites did not install/replay", err)
		}
	}
}

func privacySubjectQuery(t *testing.T, f *orgFixture) string {
	t.Helper()
	rows, err := f.pool.Raw().Query(f.ctx, organizationpg.PrivacyExportSubjectCatalogForTest)
	if err != nil {
		t.Fatal(err)
	}
	query, err := organizationpg.PrivacyExportSubjectQueryForTest(rows)
	if err != nil {
		t.Fatal("subject access path or optional-role catalog is unavailable", err)
	}
	return query
}

func readPrivacySubject(t *testing.T, f *orgFixture, tenant, subject string, expected uint64, config organizationpg.PrivacyExportSubjectConfig) (uint64, []byte, error) {
	t.Helper()
	var bound any
	if expected != 0 {
		bound = strconv.FormatUint(expected, 10)
	}
	rows, err := f.pool.Raw().Query(f.ctx, privacySubjectQuery(t, f), tenant, subject, bound, int32(config.MaximumMemberships+1))
	if err != nil {
		return 0, nil, err
	}
	return organizationpg.PrivacyExportSubjectReadForTest(rows, config)
}

func TestPrivacyExportSubjectNativeMetadataMembershipAndDrift(t *testing.T) {
	f := newOrgFixture(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "second", organization.RoleMember, 1)
	installPrivacySubject(t, f)
	before, content, err := readPrivacySubject(t, f, "org-test-basic", "second", 0, subjectReaderConfig)
	want := `[{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","name":"Example","slug":"example"},{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","organization_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","roles":["member"]}]`
	if err != nil || before == 0 || string(content) != want {
		t.Fatal("native exact static subject projection differs", err, string(content))
	}
	p, err := f.service.PrepareUpdate(f.ctx, metadataRequest(t, f, "org-test-basic", "owner", 2), "127.0.0.1")
	commitRole(t, f, p, err)
	if position, content, err := readPrivacySubject(t, f, "org-test-basic", "second", before, subjectReaderConfig); err == nil || position != 0 || content != nil {
		t.Fatal("another member's changed metadata was stamped as the old cut")
	}
	after, current, err := readPrivacySubject(t, f, "org-test-basic", "second", 0, subjectReaderConfig)
	if err != nil || after <= before || !bytes.Contains(current, []byte(`"name":"Updated metadata"`)) {
		t.Fatal("native owner rename was not visible to another retained member", err)
	}
	p, err = f.service.PrepareUpdateMember(f.ctx, roleRequest(t, f, "org-test-basic", "owner", "second", 3, 1, organization.RoleAdministrator), "127.0.0.1")
	commitRole(t, f, p, err)
	role, content, err := readPrivacySubject(t, f, "org-test-basic", "second", 0, subjectReaderConfig)
	if err != nil || role <= after || !bytes.Contains(content, []byte(`"roles":["administrator"]`)) {
		t.Fatal("native static role update was omitted", err)
	}
	p, err = f.service.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, UserID: "second", OrganizationVersion: 4, MemberVersion: 2, CorrelationID: "privacy-subject-remove"}, "127.0.0.1")
	commitRole(t, f, p, err)
	removed, retained, err := readPrivacySubject(t, f, "org-test-basic", "second", 0, subjectReaderConfig)
	if err != nil || removed <= role || !bytes.Contains(retained, []byte(`"roles":["administrator"]`)) {
		t.Fatal("retained removed membership disappeared", err)
	}
	f.create(t, "org-test-scope")
	unchanged, again, err := readPrivacySubject(t, f, "org-test-basic", "second", removed, subjectReaderConfig)
	if err != nil || unchanged != removed || !bytes.Equal(again, retained) {
		t.Fatal("foreign tenant changed the selected subject partition", err)
	}
	for _, selected := range [][2]string{{"org-test-basic", "outsider"}, {"never-written-tenant", "second"}} {
		position, content, err := readPrivacySubject(t, f, selected[0], selected[1], 0, subjectReaderConfig)
		if err != nil || position == 0 || content != nil {
			t.Fatal("verified absent native subject was invented or unavailable", err)
		}
	}
}

func TestPrivacyExportSubjectEmptyInstalledAndScopedDirectRoles(t *testing.T) {
	f := dynamicRoleFixture(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	commitRole(t, f, prepareRole(t, f, 2), nil)
	installPrivacySubject(t, f)
	before, _, err := readPrivacySubject(t, f, "org-test-basic", "member", 0, subjectReaderConfig)
	if err != nil {
		t.Fatal("installed empty assignment schema rejected an ordinary static subject", err)
	}
	p, err := f.service.PrepareAssignDynamicRole(f.ctx, roleBindingRequest(t, f, 3), "127.0.0.1")
	commitRole(t, f, p, err)
	if position, content, err := readPrivacySubject(t, f, "org-test-basic", "member", before, subjectReaderConfig); err == nil || position != 0 || content != nil {
		t.Fatal("scoped direct dynamic role was silently represented as static-only")
	}
	if _, _, err := readPrivacySubject(t, f, "org-test-basic", "owner", 0, subjectReaderConfig); err != nil {
		t.Fatal("another subject's direct role rejected an ordinary static owner", err)
	}
	p, err = f.service.PrepareRevokeDynamicRole(f.ctx, organization.RoleBindingRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: 4, RoleID: "reader", RoleVersion: 1, UserID: "member", OrganizationMemberVersion: 1, BindingVersion: 1, CorrelationID: "privacy-role-retained"}, "127.0.0.1")
	commitRole(t, f, p, err)
	if _, content, err := readPrivacySubject(t, f, "org-test-basic", "member", 0, subjectReaderConfig); err == nil || content != nil {
		t.Fatal("retained removed direct role evidence was silently discarded")
	}
}

func TestPrivacyExportSubjectScopedTeamRoles(t *testing.T) {
	f, read := unboundTeamRoleScope(t)
	installPrivacySubject(t, f)
	if _, _, err := readPrivacySubject(t, f, "org-test-basic", "member", 0, subjectReaderConfig); err != nil {
		t.Fatal("unassigned installed team role schema rejected static membership", err)
	}
	p, err := f.service.PrepareAssignTeamDynamicRole(f.ctx, teamRoleRequest(t, read, teamRoleSnapshot(t, f, read)), "127.0.0.1")
	commitRole(t, f, p, err)
	if _, content, err := readPrivacySubject(t, f, "org-test-basic", "member", 0, subjectReaderConfig); err == nil || content != nil {
		t.Fatal("a selected member's native team-derived role was omitted")
	}
	if _, _, err := readPrivacySubject(t, f, "org-test-basic", "owner", 0, subjectReaderConfig); err != nil {
		t.Fatal("another subject's team-derived role rejected a static owner", err)
	}
}

func TestPrivacyExportSubjectLimitsAndRollback(t *testing.T) {
	f := newOrgFixture(t)
	f.create(t, "org-test-basic")
	installPrivacySubject(t, f)
	before, original, err := readPrivacySubject(t, f, "org-test-basic", "owner", 0, subjectReaderConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, content, err := readPrivacySubject(t, f, "org-test-basic", "owner", before, organizationpg.PrivacyExportSubjectConfig{MaximumMemberships: 128, MaximumBytes: 2}); err == nil || content != nil {
		t.Fatal("over-byte projection was truncated or exposed")
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err := tx.Exec(f.ctx, `SELECT tenant_id FROM organization.tenant_locks WHERE tenant_id='org-test-basic' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `UPDATE organization.organizations SET name='Uncommitted reader metadata',version=version+1 WHERE tenant_id='org-test-basic'`); err != nil {
		t.Fatal(err)
	}
	position, content, err := readPrivacySubject(t, f, "org-test-basic", "owner", before, subjectReaderConfig)
	if err != nil || position != before || !bytes.Equal(content, original) {
		t.Fatal("a read acquired the tenant write lock or exposed uncommitted metadata", err)
	}
	if err := tx.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	p, err := f.service.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), ID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", Slug: "second-org", Name: "Second organization", CorrelationID: "privacy-row-limit"}, "127.0.0.1")
	commitRole(t, f, p, err)
	if _, content, err := readPrivacySubject(t, f, "org-test-basic", "owner", 0, organizationpg.PrivacyExportSubjectConfig{MaximumMemberships: 1, MaximumBytes: 64 << 10}); err == nil || content != nil {
		t.Fatal("over-row native partition was truncated or exposed")
	}
}

func TestPrivacyExportSubjectInstalledEmptyAndProviderRoles(t *testing.T) {
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304}, organizationpg.DynamicRoleMigrationSource{Version: 305}, organizationpg.TeamRoleBindingMigrationSource{Version: 306}, organizationpg.ProviderRoleGrantMigrationSource{Version: 307}, organizationpg.DirectoryTeamGrantMigrationSource{Version: 308}, organizationpg.DirectoryTeamRoleMigrationSource{Version: 309})
	f.dynamicRoles = customRoleConfig()
	f.compose(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	commitRole(t, f, prepareRole(t, f, 2), nil)
	installPrivacySubject(t, f)
	if _, _, err := readPrivacySubject(t, f, "org-test-basic", "member", 0, subjectReaderConfig); err != nil {
		t.Fatal("installed empty direct/team/provider/directory role schemas were treated as assignments", err)
	}
	// Controlled source-storage facts, not an SSO assertion/admission proof.
	for _, query := range []string{
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active) VALUES('org-test-basic','01ARZ3NDEKTSV4RRFFQ69G5FAV','provider',1,1,true)`,
		`INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids) VALUES('org-test-basic','01ARZ3NDEKTSV4RRFFQ69G5FAV','member','provider',1,1,1,now(),now(),ARRAY[]::text[])`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := readPrivacySubject(t, f, "org-test-basic", "member", 0, subjectReaderConfig); err != nil {
		t.Fatal("a scoped empty provider role set was represented as a custom assignment", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_grants SET role_ids=ARRAY['reader'] WHERE tenant_id='org-test-basic' AND user_id='member'`); err != nil {
		t.Fatal(err)
	}
	if _, content, err := readPrivacySubject(t, f, "org-test-basic", "member", 0, subjectReaderConfig); err == nil || content != nil {
		t.Fatal("a selected provider role was silently reported as a static-only projection")
	}
	if _, _, err := readPrivacySubject(t, f, "org-test-basic", "owner", 0, subjectReaderConfig); err != nil {
		t.Fatal("another subject's provider role rejected a static owner", err)
	}
}

func TestPrivacyExportSubjectDenseRetainedRolePrefixIsUnavailable(t *testing.T) {
	f := dynamicRoleFixture(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	installPrivacySubject(t, f)
	p, err := f.service.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), ID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", Slug: "role-noise", Name: "Foreign role noise", CorrelationID: "privacy-role-scope"}, "127.0.0.1")
	commitRole(t, f, p, err)
	// Retained source-storage corpus, not authority to create 5000 active roles.
	for _, query := range []string{
		`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements)
 SELECT 'org-test-basic','01ARZ3NDEKTSV4RRFFQ69G5FAW','foreign-role-'||lpad(n::text,5,'0'),'Retained synthetic role',1,'deleted','[]' FROM generate_series(1,5000) n`,
		`INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state)
 SELECT tenant_id,organization_id,role_id,'owner',1,1,'removed' FROM organization.custom_roles`,
		`ANALYZE organization.role_bindings`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := readPrivacySubject(t, f, "org-test-basic", "member", 0, subjectReaderConfig); err != nil {
		t.Fatal("5000 retained assignments outside the selected membership scope rejected static data", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements)
 SELECT 'org-test-basic','01ARZ3NDEKTSV4RRFFQ69G5FAV','retained-role-'||lpad(n::text,3,'0'),'Retained synthetic role',1,'deleted','[]' FROM generate_series(1,65) n`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state)
 SELECT tenant_id,organization_id,role_id,'owner',1,1,'removed' FROM organization.custom_roles WHERE organization_id='01ARZ3NDEKTSV4RRFFQ69G5FAV'`); err != nil {
		t.Fatal(err)
	}
	if _, content, err := readPrivacySubject(t, f, "org-test-basic", "member", 0, subjectReaderConfig); err == nil || content != nil {
		t.Fatal("an incomplete retained-role prefix was treated as proven subject absence")
	}
	if position, content, err := readPrivacySubject(t, f, "org-test-basic", "outsider", 0, subjectReaderConfig); err != nil || position == 0 || content != nil {
		t.Fatal("another subject's unrelated organization prefix rejected true membership absence", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE organization.role_bindings`); err != nil {
		t.Fatal(err)
	}
	var plan []byte
	if err := f.pool.Raw().QueryRow(f.ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+privacySubjectQuery(t, f), "org-test-basic", "member", nil, int32(subjectReaderConfig.MaximumMemberships+1)).Scan(&plan); err != nil || !bytes.Contains(plan, []byte(`"Index Name": "role_bindings_pkey"`)) {
		t.Fatal("bounded retained-role prefix missed its native PK in the normal planner", err, string(plan))
	}
	t.Logf("actual selected org role-prefix cap65 against5065 retained bindings; default plan=%s", plan)
}
