//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	importTenant       = "org-test-import"
	importDirectory    = "source-a"
	importWorkload     = "directory-sync"
	importNamespace    = "org-directory-import"
	importOrganization = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
	failedOrganization = "01ARZ3NDEKTSV4RRFFQ69G5FAX"
)

type organizationImportPolicy struct {
	fixturePolicy
	denyCreate *atomic.Bool
	tenant     identity.TenantID
}

func (p organizationImportPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if dc.Request.Subject.Kind != authorization.SubjectServiceAccount {
		if p.denyCreate != nil && p.denyCreate.Load() && dc.Request.Action == authorization.Action(organization.Create) {
			return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
		}
		return p.fixturePolicy.Decide(ctx, dc)
	}
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := dc.Request
	outcome := authorization.Deny
	if dc.PolicyRevision == 1 && r.Tenant == authorization.TenantID(p.tenant) && r.Subject.ID == importWorkload &&
		r.Action == "identity.organization.directory-import" && r.Resource.Type == "identity.organization" &&
		(r.Resource.ID == importOrganization || r.Resource.ID == failedOrganization) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

func TestDirectoryOrganizationImportNative(t *testing.T) {
	f := newOrgFixtureWithIdentities(t, []identity.TenantID{importTenant}, nil)
	installOrganizationImporter(t, f, importTenant, 301)
	makeRequest := func(version, expected uint64) organizationpg.DirectoryOrganizationImportRequest {
		return directoryOrganizationRequest(t, f, importTenant, version, expected, organization.DirectoryOrganizationSourcePresent)
	}
	first := makeRequest(100, 0)
	first.Name, first.Slug = "Canonical organization", "canonical"
	wrong := first
	wrong.SourceCaller.Request.Subject.ID = "other-workload"
	if got, err := f.service.PrepareDirectoryOrganizationImport(f.ctx, wrong, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) || got != (organizationpg.PreparedCommand{}) {
		t.Fatal("different workload was admitted", err)
	}
	prepared, err := f.service.PrepareDirectoryOrganizationImport(f.ctx, first, "127.0.0.1")
	if err != nil {
		t.Fatal("admit initial snapshot and independent owner session", err)
	}
	f.directoryImportDenyCreate.Store(true)
	if r, err := f.service.Execute(f.ctx, prepared); !errors.Is(err, organization.ErrForbidden) || r.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("revoked normal create permission allowed the prepared import", err)
	}
	f.directoryImportDenyCreate.Store(false)
	result, err := f.service.Execute(f.ctx, prepared)
	if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.OrganizationID != importOrganization {
		var invalid identity.InvalidInputError
		if errors.As(err, &invalid) {
			t.Fatalf("create and bind the canonical organization: outcome=%d invalid field=%s", result.Receipt.Outcome, invalid.Field)
		}
		t.Fatal("create and bind the canonical organization", result.Receipt.Outcome, err)
	}
	again, err := f.service.Execute(f.ctx, prepared)
	if err != nil || again.Receipt.Outcome != identity.CommitOutcomeCommitted || again.Receipt.AuditEventID != result.Receipt.AuditEventID {
		t.Fatal("exact replay generated a different receipt", again.Receipt.Outcome, err)
	}
	recovery, err := prepared.Recovery()
	if err != nil {
		t.Fatal("get original recovery binding", err)
	}
	recovered, err := f.service.RecoverDirectoryOrganizationImport(f.ctx, first.Owner, first.SourceCaller, recovery)
	if err != nil || recovered.Receipt.Outcome != identity.CommitOutcomeCommitted || recovered.Receipt.AuditEventID != result.Receipt.AuditEventID {
		t.Fatal("historical recovery did not retain the original audit receipt", err)
	}
	failed := makeRequest(100, 0)
	failed.Snapshot.OrganizationID = failedOrganization
	failed.SourceCaller.Request.Resource.ID = failedOrganization
	failed.Name, failed.Slug = "Another organization", first.Slug
	conflicting, err := f.service.PrepareDirectoryOrganizationImport(f.ctx, failed, "127.0.0.1")
	if err != nil {
		t.Fatal("admit initial snapshot before checking slug inside Work", err)
	}
	denied, err := f.service.Execute(f.ctx, conflicting)
	if err == nil || denied.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("allocation with conflicting slug did not durably roll back", err)
	}
	failedRecovery, err := conflicting.Recovery()
	if err != nil {
		t.Fatal("original failed import recovery binding", err)
	}
	denied, _ = f.service.RecoverDirectoryOrganizationImport(f.ctx, failed.Owner, failed.SourceCaller, failedRecovery)
	if denied.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("failed creation lost its scoped receipt because it had no owner row")
	}
	for _, tc := range []struct {
		name string
		req  organizationpg.DirectoryOrganizationImportRequest
	}{
		{"stale source", makeRequest(99, 1)},
		{"different external key", func() organizationpg.DirectoryOrganizationImportRequest {
			r := makeRequest(101, 1)
			r.Snapshot.ExternalID = "another-record"
			return r
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := f.service.PrepareDirectoryOrganizationImport(f.ctx, tc.req, "127.0.0.1")
			if err == nil {
				r, e := f.service.Execute(f.ctx, p)
				if e == nil || r.Receipt.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("conflicting snapshot committed", e)
				}
				return
			}
			if !errors.Is(err, organization.ErrConflict) {
				t.Fatal("unexpected admission failure", err)
			}
		})
	}
	advance, err := f.service.PrepareDirectoryOrganizationImport(f.ctx, makeRequest(101, 1), "127.0.0.1")
	if err != nil {
		t.Fatal("admit a newer snapshot", err)
	}
	if r, err := f.service.Execute(f.ctx, advance); err != nil || r.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("advance only source mapping", err)
	}
	staleWorkload, err := f.service.PrepareDirectoryOrganizationImport(f.ctx, makeRequest(102, 1), "127.0.0.1")
	if err != nil {
		t.Fatal("prepare before workload epoch advance", err)
	}
	change, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal("begin workload epoch advance", err)
	}
	defer change.Rollback(f.ctx)
	if _, err := authority.AdvanceAuthority(f.ctx, change, authority.AuthorityScope{
		TenantID: importTenant, PolicyNamespace: importNamespace, SubjectID: importWorkload,
	}, 1, time.Second); err != nil {
		t.Fatal("advance workload authority", err)
	}
	if err := change.Commit(f.ctx); err != nil {
		t.Fatal("commit workload epoch advance", err)
	}
	if r, err := f.service.Execute(f.ctx, staleWorkload); err == nil || r.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("stale workload authority reached the mutation", err)
	}
	var owner, current, version, memberCount string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT m.user_id::text,d.source_version::text,o.version::text,o.member_count::text
FROM organization.organizations o JOIN organization.memberships m USING (tenant_id,organization_id)
JOIN organization.directory_organization_imports d USING (tenant_id,organization_id)
WHERE o.tenant_id=$1 AND o.organization_id=$2 AND m.role='owner'`, importTenant, importOrganization).
		Scan(&owner, &current, &version, &memberCount); err != nil || owner != "owner" || current != "101" || version != "1" || memberCount != "1" {
		t.Fatal("import changed local organization authority or assigned the service account as owner", err)
	}
}

func installOrganizationImporter(t *testing.T, f *orgFixture, tenant identity.TenantID, version migrations.Version) {
	t.Helper()
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal("new migration backend", err)
	}
	runner, err := migrations.NewRunner(organizationpg.DirectoryOrganizationImportMigrationSource{Base: f.history, Version: version}, backend)
	if err != nil {
		t.Fatal("compose the existing database history", err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("install directory import storage", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal("begin source authority bootstrap", err)
	}
	defer tx.Rollback(f.ctx)
	if _, err := authority.InitializeAuthority(f.ctx, tx, authority.AuthorityScope{
		TenantID: authorization.TenantID(tenant), PolicyNamespace: importNamespace, SubjectID: importWorkload,
	}, time.Second); err != nil {
		t.Fatal("initialize real directory actor authority", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal("commit real directory actor authority", err)
	}
	f.directoryImport = organizationpg.DirectoryOrganizationImportConfig{
		TenantID: tenant, SourceID: importDirectory, ActorID: importWorkload, ActorPolicyNamespace: importNamespace,
		AdmissionKey: [32]byte{0x19},
	}
	f.directoryImportDenyCreate = &atomic.Bool{}
	f.compose(t)
}

func directoryOrganizationRequest(t *testing.T, f *orgFixture, tenant identity.TenantID, version, expected uint64, state organization.DirectoryOrganizationSourceState) organizationpg.DirectoryOrganizationImportRequest {
	t.Helper()
	return organizationpg.DirectoryOrganizationImportRequest{
		Owner: f.auth(string(tenant), "owner"), CommandID: commandID(t),
		Snapshot: organization.DirectoryOrganizationImportSnapshot{
			TenantID: tenant, SourceID: importDirectory, ExternalID: "source-record", OrganizationID: importOrganization,
			SourceVersion: version, State: state,
		},
		SourceCaller: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
			Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: importWorkload},
			Action: "identity.organization.directory-import", Resource: authorization.Resource{Type: "identity.organization", ID: importOrganization},
		}},
		ActorAuthorityVersion: 1, ExpectedOrganizationVersion: expected,
		CorrelationID: "org-import",
	}
}

func TestDirectoryOrganizationImportNativeTombstone(t *testing.T) {
	f := newOwnerFixture(t, true)
	tenant := transferTenants["org-test-basic"]
	installOrganizationImporter(t, f.orgFixture, identity.TenantID(tenant), 312)
	assertDirectoryOrganizationTombstone(t, f, tenant)
}

func assertDirectoryOrganizationTombstone(t *testing.T, f *ownerFixture, tenant string) {
	t.Helper()
	importRequest := func(version, expected uint64, state organization.DirectoryOrganizationSourceState) organizationpg.DirectoryOrganizationImportRequest {
		return directoryOrganizationRequest(t, f.orgFixture, identity.TenantID(tenant), version, expected, state)
	}
	submit := func(input organizationpg.DirectoryOrganizationImportRequest) (organization.StoreResult, error) {
		t.Helper()
		prepared, err := f.service.PrepareDirectoryOrganizationImport(f.ctx, input, "127.0.0.1")
		if err != nil {
			return organization.StoreResult{}, err
		}
		return f.service.Execute(f.ctx, prepared)
	}
	initial := importRequest(10, 0, organization.DirectoryOrganizationSourcePresent)
	initial.Name, initial.Slug = "Archived directory organization", "archive-directory"
	prepared, err := f.service.PrepareDirectoryOrganizationImport(f.ctx, initial, "127.0.0.1")
	if err != nil {
		t.Fatal("prepare the initial canonical organization", err)
	}
	inserted, err := f.service.Execute(f.ctx, prepared)
	if err != nil || inserted.Receipt.Outcome != identity.CommitOutcomeCommitted || inserted.OrganizationID != importOrganization {
		t.Fatal("initial canonical import failed", err)
	}
	replayed, err := f.service.Execute(f.ctx, prepared)
	if err != nil || replayed.Receipt.Outcome != identity.CommitOutcomeCommitted || replayed.Receipt.AuditEventID != inserted.Receipt.AuditEventID {
		t.Fatal("exact organization replay must return the original audit receipt", err)
	}
	conflicting := importRequest(10, 1, organization.DirectoryOrganizationSourcePresent)
	conflicting.Snapshot.ExternalID = "another-record"
	for _, trial := range []struct {
		name    string
		request organizationpg.DirectoryOrganizationImportRequest
	}{
		{"stale snapshot", importRequest(9, 1, organization.DirectoryOrganizationSourcePresent)},
		{"conflicting external key", conflicting},
	} {
		result, err := submit(trial.request)
		var nativeConflict identity.ConflictError
		if !(errors.Is(err, organization.ErrConflict) || errors.As(err, &nativeConflict)) || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal(trial.name, "was not safely denied", err)
		}
	}
	if result, err := submit(importRequest(11, 1, organization.DirectoryOrganizationSourceTombstone)); err == nil || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("source snapshot performed local archival", err)
	}
	// Both local state changes must use the existing protected lifecycle API.
	transition := func(op organization.Operation, version uint64) {
		t.Helper()
		req := organization.LifecycleRequest{Authentication: initial.Owner, CommandID: commandID(t),
			OrganizationID: importOrganization, OrganizationVersion: version, Reason: "maintenance", CorrelationID: "directory-lifecycle",
			Proof: issueTransferProof(t, f.ctx, f.proofOwner, initial.Owner, identity.UserID(transferUser("owner")), 1, transferFixturePassword, op)}
		prepare := f.service.PrepareArchive
		if op == organization.Restore {
			prepare = f.service.PrepareRestore
		}
		p, err := prepare(f.ctx, req, "127.0.0.1")
		if err != nil {
			t.Fatal("prepare the existing lifecycle command", err)
		}
		if result, err := f.service.Execute(f.ctx, p); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("execute the existing lifecycle command", err)
		}
	}
	transition(organization.Archive, 1)
	if result, err := submit(importRequest(11, 2, organization.DirectoryOrganizationSourceTombstone)); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("owner could not retain the source tombstone", err)
	}
	transition(organization.Restore, 2)
	if result, err := submit(importRequest(12, 3, organization.DirectoryOrganizationSourcePresent)); err == nil || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("local restoration resurrected the terminal source", err)
	}
	var version string
	var sourceState int16
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT source_version::text,source_state
FROM organization.directory_organization_imports WHERE tenant_id=$1 AND organization_id=$2`, tenant, importOrganization).
		Scan(&version, &sourceState); err != nil || version != "11" || sourceState != 2 {
		t.Fatal("the terminal source mapping changed", err)
	}
}
