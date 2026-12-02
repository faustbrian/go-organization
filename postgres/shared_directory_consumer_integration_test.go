//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identifier/v2/ulid"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	importUser  = "01ARZ3NDEKTSV4RRFFQ69G5FAW"
	deletedUser = "01ARZ3NDEKTSV4RRFFQ69G5FAY"
)

func TestSharedDirectoryConsumer(t *testing.T) {
	f := newOwnerFixture(t, true)
	tenant := transferTenants["org-test-basic"]
	installOrganizationImporter(t, f.orgFixture, identity.TenantID(tenant), 312)
	f.configuration.Core.ValidateCanonicalID = func(_ context.Context, id organization.ID) error {
		_, err := ulid.Parse(string(id))
		return err
	}
	var err error
	f.service, err = organizationpg.NewService(f.participant, f.configuration)
	if err != nil {
		t.Fatal(err)
	}
	assertSharedDirectoryUser(t, f.orgFixture, identity.TenantID(tenant))
	assertDirectoryOrganizationTombstone(t, f, tenant)
}

type directoryUserPolicy struct {
	tenant authorization.TenantID
}

func (p directoryUserPolicy) Decide(ctx context.Context, input authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := input.Request
	outcome := authorization.Deny
	if input.PolicyRevision == 1 && r.Tenant == p.tenant &&
		r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == importWorkload &&
		r.Action == identity.DirectoryUserImportOperation && r.Resource.Type == "identity.user" &&
		(r.Resource.ID == importUser || r.Resource.ID == deletedUser) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

func assertSharedDirectoryUser(t *testing.T, f *orgFixture, tenant identity.TenantID) {
	t.Helper()
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (organizationpg.DirectoryOrganizationImportMigrationSource{Base: f.history, Version: 312}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(kernel.DirectoryUserImportMigrationSource{Base: migrationList(history), Version: 313}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("apply user import migration to the same history", err)
	}
	repo, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, audits, outbox})
	if err != nil {
		t.Fatal(err)
	}
	policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: directoryUserPolicy{tenant: authorization.TenantID(tenant)}, PolicyVersion: 1}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{
		MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x45}},
		AdmissionPolicy: policy, QueryPolicy: policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	service, err := kernel.NewDirectoryUserImportService(coordinator, repo, kernel.DirectoryUserImportServiceConfig{
		TenantID: tenant, SourceID: importDirectory, ActorID: importWorkload,
		GlobalAuthorityID: f.profile.GlobalAuthorityID, ActorPolicyNamespace: importNamespace,
		PolicyID: "directory-user-import", RetentionPolicyVersion: 1,
		ValidateCanonicalUserID: func(_ context.Context, user identity.UserID) error {
			_, err := ulid.Parse(string(user))
			return err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	request := func(user identity.UserID, external identity.DirectoryExternalID, sourceVersion, userVersion uint64, state identity.DirectoryUserSourceState) kernel.DirectoryUserImportRequest {
		return kernel.DirectoryUserImportRequest{
			CommandID: commandID(t), GlobalVersion: 1, TenantVersion: 1, ActorVersion: 1, ExpectedUserVersion: userVersion,
			Snapshot: identity.DirectoryUserImportSnapshot{TenantID: tenant, SourceID: importDirectory, ExternalID: external, UserID: user, SourceVersion: sourceVersion, State: state},
			Caller: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
				Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: importWorkload},
				Action: identity.DirectoryUserImportOperation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
			}},
		}
	}
	initial := request(importUser, "user-record", 2, 0, identity.DirectoryUserSourcePresent)
	inserted, err := service.Import(f.ctx, initial)
	if err != nil || inserted.Outcome != identity.CommitOutcomeCommitted || inserted.User != (identity.User{TenantID: tenant, ID: importUser, Version: 1, Status: identity.StatusActive}) {
		var invalid identity.InvalidInputError
		if errors.As(err, &invalid) {
			t.Fatal("canonical user import rejected field", invalid.Field)
		}
		t.Fatal("combined consumer did not retain the canonical user", inserted.Outcome, err)
	}
	replayed, err := service.Import(f.ctx, initial)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.AuditEventID != inserted.AuditEventID {
		t.Fatal("exact user replay must return the original audit receipt", err)
	}
	tombstone, err := service.Import(f.ctx, request(deletedUser, "retired-user", 10, 0, identity.DirectoryUserSourceTombstone))
	if err != nil || tombstone.Outcome != identity.CommitOutcomeCommitted || tombstone.User.ID != deletedUser || tombstone.User.Status != identity.StatusDeleted {
		t.Fatal("combined consumer did not retain the canonical user tombstone", tombstone.Outcome, err)
	}
	for _, test := range []struct {
		name string
		req  kernel.DirectoryUserImportRequest
		want error
	}{
		{"stale", request(importUser, "user-record", 1, 1, identity.DirectoryUserSourcePresent), identity.ErrDirectoryUserImportStale},
		{"conflicting duplicate", request(deletedUser, "user-record", 3, 0, identity.DirectoryUserSourcePresent), identity.ErrDirectoryUserImportConflict},
		{"resurrection", request(deletedUser, "retired-user", 11, 1, identity.DirectoryUserSourcePresent), identity.ErrDirectoryUserImportTerminal},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := service.Import(f.ctx, test.req)
			if !errors.Is(err, test.want) || result.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("expected scoped terminal denial", result.Outcome, err)
			}
		})
	}
}
