//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func providerDirectoryFenceSnapshot(t *testing.T, f *orgFixture, scope organizationpg.SSOProviderDirectoryInventoryScope, retiring bool) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'organizations',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,organization_id) FROM organization.organizations x),
 'members',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships x),
 'users',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,user_id) FROM identity.users x),
 'authority',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities x),
 'sources',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources x),
 'memberships',(SELECT jsonb_agg(CASE WHEN $4 AND tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id='connection' AND member_version=1 THEN to_jsonb(x)-'active'-'version' ELSE to_jsonb(x) END ORDER BY tenant_id,organization_id,user_id,member_version,provider_id,connection_id) FROM organization.directory_membership_grants x),
 'teams',(SELECT jsonb_agg(CASE WHEN $4 AND tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id='other-connection' AND group_id='group-a' THEN to_jsonb(x)-'active'-'version' ELSE to_jsonb(x) END ORDER BY tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id) FROM organization.directory_team_grants x)
 )::text`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), retiring).Scan(&snapshot); err != nil {
		t.Fatal("snapshot directory sources and native authority", err)
	}
	return snapshot
}

func providerDirectoryFenceBegin(t *testing.T, f *orgFixture) pgx.Tx {
	t.Helper()
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = tx.Rollback(ctx)
	})
	if _, err := tx.Exec(f.ctx, `SET LOCAL lock_timeout='500ms'; SET LOCAL statement_timeout='2s'`); err != nil {
		t.Fatal("bound old-writer lock waits", err)
	}
	return tx
}

func TestSSOProviderDirectoryInventoryFenceRejectsPastBinaryWritesAtCommit(t *testing.T) {
	f, _, scope := providerDirectoryInventoryFixture(t)
	args := []any{string(scope.TenantID), string(scope.OrganizationID)}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_team_grants SET active=false,version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='connection' AND group_id='group-a'`, args...); err != nil {
		t.Fatal("retain an exact inactive team successor for reactivation checks", err)
	}
	for _, scenario := range []struct {
		name  string
		query string
	}{
		{"membership-insert", `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,'member',1,'provider','old-insert','old-resource',1,true)`},
		{"membership-reattach-to-deleted", `UPDATE organization.directory_membership_grants SET provider_id='provider',connection_id='old-reattach' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='other-provider' AND connection_id='connection'`},
		{"membership-detach-from-deleted", `UPDATE organization.directory_membership_grants SET provider_id='other-provider',connection_id='old-detach' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='connection'`},
		{"membership-reactivate", `UPDATE organization.directory_membership_grants SET active=true,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='retired-connection'`},
		{"membership-delete", `DELETE FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='connection'`},
		{"membership-retire-without-successor", `UPDATE organization.directory_membership_grants SET active=false WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='connection'`},
		{"team-insert", `INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active) VALUES($1,$2,'provider','old-insert','group-a','engineering','member',1,1,true)`},
		{"team-reattach-to-deleted", `UPDATE organization.directory_team_grants SET provider_id='provider',connection_id='old-reattach' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='other-provider' AND connection_id='connection'`},
		{"team-detach-from-deleted", `UPDATE organization.directory_team_grants SET provider_id='other-provider',connection_id='old-detach' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='other-connection' AND group_id='group-a'`},
		{"team-reactivate", `UPDATE organization.directory_team_grants SET active=true,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='connection' AND group_id='group-a'`},
		{"team-delete", `DELETE FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='other-connection' AND group_id='group-a'`},
		{"team-retire-without-successor", `UPDATE organization.directory_team_grants SET active=false WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='other-connection' AND group_id='group-a'`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			before := providerDirectoryFenceSnapshot(t, f, scope, false)
			tx := providerDirectoryFenceBegin(t, f)
			changed, err := tx.Exec(f.ctx, scenario.query, args...)
			if err != nil || changed.RowsAffected() != 1 {
				t.Fatal("original SQL statement must reach its deferred provider fence", err)
			}
			assertProviderDeletionError(t, tx.Commit(f.ctx), "23514")
			if providerDirectoryFenceSnapshot(t, f, scope, false) != before {
				t.Fatal("refused old writer changed selected history or non-target authority")
			}
		})
	}

	t.Run("unrelated-source-remains-writable", func(t *testing.T) {
		tx := providerDirectoryFenceBegin(t, f)
		for _, query := range []string{
			`INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,'member',1,'other-provider','normal-write','normal-resource',1,true)`,
			`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active) VALUES($1,$2,'other-provider','normal-write','group-a','engineering','member',1,1,true)`,
		} {
			changed, err := tx.Exec(f.ctx, query, args...)
			if err != nil || changed.RowsAffected() != 1 {
				t.Fatal("ordinary unrelated source write", err)
			}
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal("deleted-provider guard blocked a normal unrelated source", err)
		}
		var memberships, teams int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='other-provider' AND connection_id='normal-write' AND active AND version=1),
 (SELECT count(*) FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='other-provider' AND connection_id='normal-write' AND active AND version=1)`, args...).Scan(&memberships, &teams); err != nil || memberships != 1 || teams != 1 {
			t.Fatal("unrelated writes were not durably retained", err)
		}
	})

	t.Run("exact-successor-retirement-remains-writable", func(t *testing.T) {
		before := providerDirectoryFenceSnapshot(t, f, scope, true)
		tx := providerDirectoryFenceBegin(t, f)
		for _, query := range []string{
			`UPDATE organization.directory_membership_grants SET active=false,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='connection'`,
			`UPDATE organization.directory_team_grants SET active=false,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider' AND connection_id='other-connection' AND group_id='group-a'`,
		} {
			changed, err := tx.Exec(f.ctx, query, args...)
			if err != nil || changed.RowsAffected() != 1 {
				t.Fatal("retire one exact active source contribution", err)
			}
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal("guard blocked exact version-plus-one retirement", err)
		}
		var membershipVersion, teamVersion string
		var membershipActive, teamActive bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT m.version::text,m.active,g.version::text,g.active
 FROM organization.directory_membership_grants m JOIN organization.directory_team_grants g USING(tenant_id,organization_id,provider_id)
 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.provider_id='provider' AND m.connection_id='connection'
 AND g.connection_id='other-connection' AND g.group_id='group-a'`, args...).Scan(&membershipVersion, &membershipActive, &teamVersion, &teamActive); err != nil || membershipVersion != "8" || membershipActive || teamVersion != "2" || teamActive {
			t.Fatal("exact retained directory successors", err)
		}
		if providerDirectoryFenceSnapshot(t, f, scope, true) != before {
			t.Fatal("exact retirement changed non-target source or native authority")
		}
	})
}

func TestSSOProviderDirectoryInventoryFenceOrdersDeletionAgainstOlderOpenWriter(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		insert string
		count  string
	}{
		{"membership", `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,'member',1,'other-provider','older-writer','older-resource',1,true)`, `SELECT count(*) FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='other-provider' AND connection_id='older-writer'`},
		{"team", `INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active) VALUES($1,$2,'other-provider','older-writer','group-a','engineering','member',1,1,true)`, `SELECT count(*) FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='other-provider' AND connection_id='older-writer'`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f, _, scope := providerDirectoryInventoryFixture(t)
			args := []any{string(scope.TenantID), string(scope.OrganizationID)}
			var beforeVersion string
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, args...).Scan(&beforeVersion); err != nil {
				t.Fatal(err)
			}
			older := providerDirectoryFenceBegin(t, f)
			changed, err := older.Exec(f.ctx, scenario.insert, args...)
			if err != nil || changed.RowsAffected() != 1 {
				t.Fatal("old binary must stage its grant while the source is active", err)
			}
			deletionArgs := append(append([]any(nil), args...), "other-provider", "3", "3", bytes.Repeat([]byte{0x42}, 16))
			deleted := providerDirectoryFenceBegin(t, f)
			if _, err := deleted.Exec(f.ctx, projectProviderDeletion, deletionArgs...); err != nil {
				t.Fatal("stage competing permanent provider deletion", err)
			}
			deletionErr := deleted.Commit(f.ctx)
			oldCommittedFirst := false
			if deletionErr != nil {
				var lockFailure *pgconn.PgError
				if !errors.As(deletionErr, &lockFailure) || lockFailure.Code != "55P03" {
					t.Fatal("competing deletion failed for a reason other than serialized parent locking", deletionErr)
				}
				if err := older.Commit(f.ctx); err != nil {
					t.Fatal("pre-deletion writer could not finish before the blocked deletion", err)
				}
				oldCommittedFirst = true
				retry := providerDirectoryFenceBegin(t, f)
				if _, err := retry.Exec(f.ctx, projectProviderDeletion, deletionArgs...); err != nil {
					t.Fatal("retry deletion after serialized older writer", err)
				}
				if err := retry.Commit(f.ctx); err != nil {
					t.Fatal("deletion did not commit after the older writer released its locks", err)
				}
			} else {
				assertProviderDeletionError(t, older.Commit(f.ctx), "23514")
			}
			var deletedAndAdvanced bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT o.version=$3::numeric+1 AND NOT p.active AND p.generation=3 AND p.mapping_version=3 AND p.deletion_cascade_id=$4
 FROM organization.organizations o JOIN organization.provider_role_sources p USING(tenant_id,organization_id)
 WHERE o.tenant_id=$1 AND o.organization_id=$2 AND p.provider_id='other-provider'`, args[0], args[1], beforeVersion, bytes.Repeat([]byte{0x42}, 16)).Scan(&deletedAndAdvanced); err != nil || !deletedAndAdvanced {
				t.Fatal("competing deletion lacks its single organization authority advance", err)
			}
			var retained int
			wantRetained := 0
			if oldCommittedFirst {
				wantRetained = 1
			}
			if err := f.pool.Raw().QueryRow(f.ctx, scenario.count, args...).Scan(&retained); err != nil || retained != wantRetained {
				t.Fatal("old-writer durability disagrees with proven commit order", err)
			}
			fenced := providerDirectoryFenceBegin(t, f)
			insert := scenario.insert
			if oldCommittedFirst {
				// The earlier row is valid retained history, so use a distinct
				// connection to test admission after the deletion commits.
				if scenario.name == "membership" {
					insert = `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,'member',1,'other-provider','after-deletion','older-resource',1,true)`
				} else {
					insert = `INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active) VALUES($1,$2,'other-provider','after-deletion','group-a','engineering','member',1,1,true)`
				}
			}
			if _, err := fenced.Exec(f.ctx, insert, args...); err != nil {
				t.Fatal("post-deletion SQL did not reach deferred fence", err)
			}
			assertProviderDeletionError(t, fenced.Commit(f.ctx), "23514")
		})
	}
}
