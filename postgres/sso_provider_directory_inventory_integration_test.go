//go:build integration

package postgres_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

func providerDirectoryInventoryFixture(t *testing.T) (*orgFixture, *organizationpg.Repository, organizationpg.SSOProviderDirectoryInventoryScope) {
	t.Helper()
	f, team := directoryTeamRetirementFixture(t)
	s := team.scope
	scope := organizationpg.SSOProviderDirectoryInventoryScope{TenantID: s.Scope.TenantID, OrganizationID: s.Scope.OrganizationID,
		ProviderID: s.Scope.ProviderID, CascadeID: s.CascadeID, SourceGeneration: s.SourceGeneration, MappingVersion: s.MappingVersion}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	t.Cleanup(func() { _ = db.Close() })
	store, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	store, err = store.ForNamespace("provider_directory_inventory")
	if err != nil {
		t.Fatal(err)
	}
	directory := organizationpg.DirectoryMembershipMigrationSource{Version: 500}
	runner, err := migrations.NewRunner(directory, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants
 (tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
 VALUES($1,$2,'member',1,$3,'connection','resource',7,true),($1,$2,'member',1,$3,'retired-connection','retired-resource',8,false),
 ($1,$2,'member',1,'other-provider','connection','other-resource',9,true)`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID)); err != nil {
		t.Fatal("retain pre-existing directory history before inventory migrations", err)
	}
	storage := organizationpg.SSOProviderDirectoryInventoryMigrationSource{
		MembershipGuardVersion: 501, TeamGuardVersion: 502, MembershipIndexVersion: 503, TeamIndexVersion: 504,
	}
	base, err := directory.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := storage.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	next, err := migrations.NewRunner(migrationList(append(base, steps...)), store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := next.Up(f.ctx); err != nil {
		t.Fatal("install actual provider inventory indexes and past-binary write fence", err)
	}
	return f, team.repository, scope
}

func TestSSOProviderDirectoryInventoryBoundsActiveWorkAndPreservesForeignRows(t *testing.T) {
	f, repository, scope := providerDirectoryInventoryFixture(t)
	ctx := f.ctx
	page, err := repository.ObserveSSOProviderDirectoryInventory(ctx, scope, 2)
	if err != nil || len(page.Teams) != 2 || len(page.Memberships) != 0 || !page.More || page.Teams[0].Scope.GroupID != "group-a" || page.Teams[1].Scope.GroupID != "other-group" {
		t.Fatal("team-first bounded exact active work page", err)
	}
	for _, bad := range []uint16{0, 65} {
		if got, err := repository.ObserveSSOProviderDirectoryInventory(ctx, scope, bad); !errors.Is(err, organization.ErrInvalidInput) || len(got.Teams)+len(got.Memberships) != 0 {
			t.Fatal("invalid limit disclosed inventory", err)
		}
	}
	foreign := scope
	foreign.CascadeID = identity.CascadeID("AgICAgICAgICAgICAgICAg")
	if got, err := repository.ObserveSSOProviderDirectoryInventory(ctx, foreign, 4); err == nil || len(got.Teams)+len(got.Memberships) != 0 {
		t.Fatal("foreign cascade disclosed exact active inventory", err)
	}
	args := []any{string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID)}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.directory_team_grants SET active=false,version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id='connection'`, args...); err != nil {
		t.Fatal("represented native exact retirement successor must remain writable", err)
	}
	page, err = repository.ObserveSSOProviderDirectoryInventory(ctx, scope, 2)
	if err != nil || len(page.Teams) != 1 || len(page.Memberships) != 1 || page.More || page.Teams[0].Scope.ConnectionID != "other-connection" ||
		page.Memberships[0].Source.ResourceID != "resource" || page.Memberships[0].MemberVersion != 1 || page.Memberships[0].Version != 7 {
		t.Fatal("retry selects current retained active work without skipped history", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.directory_membership_grants SET active=false,version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id='connection'`, args...); err != nil {
		t.Fatal("retire the selected membership contribution", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.directory_team_grants SET active=false,version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id='other-connection'`, args...); err != nil {
		t.Fatal("retire the remaining exact team contribution", err)
	}
	page, err = repository.ObserveSSOProviderDirectoryInventory(ctx, scope, 2)
	var remaining int
	if err != nil || page.More || len(page.Teams)+len(page.Memberships) != 0 {
		t.Fatal("retired history or foreign active source is not current work", err)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM organization.directory_membership_grants WHERE provider_id='other-provider' AND active`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatal("inventory and selected retirement altered foreign history", err)
	}
}
