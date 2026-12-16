//go:build integration

package postgres_test

import (
	"testing"

	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestPrivacyExportSubjectUnavailableAndChangingSchema(t *testing.T) {
	t.Run("missing_all_state_access_path", func(t *testing.T) {
		f := newOrgFixture(t)
		rows, err := f.pool.Raw().Query(f.ctx, organizationpg.PrivacyExportSubjectCatalogForTest)
		if err != nil {
			t.Fatal(err)
		}
		if query, err := organizationpg.PrivacyExportSubjectQueryForTest(rows); err == nil || query != "" {
			t.Fatal("an absent optional all-state index enabled a potentially unbounded read")
		}
	})
	t.Run("missing_installed_visibility", func(t *testing.T) {
		f := newOrgFixture(t, organizationpg.MembershipSubjectIndexMigrationSource{Version: 301})
		f.create(t, "org-test-basic")
		if position, content, err := readPrivacySubject(t, f, "never-written-tenant", "owner", 0, subjectReaderConfig); err == nil || position != 0 || content != nil {
			t.Fatal("uninstalled tracking was inferred to mean a never-written empty partition")
		}
	})
	t.Run("role_schema_installed_after_catalog_discovery", func(t *testing.T) {
		f := newOrgFixture(t)
		f.create(t, "org-test-basic")
		installPrivacySubject(t, f)
		before := privacySubjectQuery(t, f)
		steps, err := (organizationpg.DynamicRoleMigrationSource{Version: 12002}).Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(f.ctx)
		if _, err := tx.Exec(f.ctx, steps[0].UpSQL()); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		rows, err := f.pool.Raw().Query(f.ctx, before, "org-test-basic", "owner", nil, int32(subjectReaderConfig.MaximumMemberships+1))
		if err != nil {
			t.Fatal(err)
		}
		if position, content, err := organizationpg.PrivacyExportSubjectReadForTest(rows, subjectReaderConfig); err == nil || position != 0 || content != nil {
			t.Fatal("a changed role-owner catalog silently skipped its new assignment partition")
		}
		if _, _, err := readPrivacySubject(t, f, "org-test-basic", "owner", 0, subjectReaderConfig); err != nil {
			t.Fatal("newly installed empty role schema did not qualify through actual scoped evidence", err)
		}
	})
}
