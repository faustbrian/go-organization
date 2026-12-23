//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-organization/postgres/credentialauthority"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/pgconn"
)

// epochFenceOwner is a test consumer that only applies RequireCredentialEpoch
// in its own Work, as a credential owner retiring credentials would.
type epochFenceOwner struct {
	epochs  *credentialauthority.Repository
	epoch   credentialauthority.CredentialEpoch
	command identity.Command
	during  func(context.Context) error
	fence   error
	probe   error
}

func epochFenceOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "organization", OperationID: "organization.credential-epoch-fence-test", SchemaID: "credential-epoch-fence-test-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func (*epochFenceOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.credential-epoch-fence-test", Version: 1}
}

func (*epochFenceOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{epochFenceOperation()}
}

func (p *epochFenceOwner) ValidateFeatureCommand(c identity.Command, _ kernel.CommandPlan) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *epochFenceOwner) ApplyFeature(ctx context.Context, w kernel.Work, _ identity.Command) (identity.FeatureReceipt, error) {
	p.fence = p.epochs.RequireCredentialEpoch(ctx, w, p, p.epoch)
	if p.fence != nil {
		return identity.FeatureReceipt{}, p.fence
	}
	if p.during != nil {
		p.probe = p.during(ctx)
	}
	return identity.FeatureReceipt{Operation: epochFenceOperation(), BeforeVersion: 0, AfterVersion: 1}, nil
}

func (p *epochFenceOwner) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return nil
}

func (*epochFenceOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

// runEpochFence executes one genuine coordinator command whose only effect is
// the credential epoch fence, and returns the fence result and commit outcome.
func runEpochFence(t *testing.T, f *orgFixture, p *epochFenceOwner, tenant identity.TenantID) (identity.CommandResult, error) {
	t.Helper()
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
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
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, p})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x56}}, QueryPolicy: &kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	op := epochFenceOperation()
	binding := identity.CommandBinding{CommandID: commandID(t), TenantID: tenant, UserID: "owner", ActorID: "owner", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, PolicyID: "organization", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "credential-epoch-fence", RecordID: string(metadataOrganization)}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "credential_epoch_fence"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "owner"}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": subject, "aggregate.id": binding.RecordID, "aggregate.before_version": "0", "aggregate.after_version": strconv.Itoa(1), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := kernel.LifecyclePlan{EventType: "organization.credential_epoch_fence_tested.v1", AfterVersion: 1}
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	result, _ := executeDirectoryTeamNative(f.ctx, coordinator, p.command, plan)
	return result, p.fence
}

// RequireCredentialEpoch accepts only the exact observed state, version and
// epoch in the caller's own tenant Work, denies a missing row, and holds the
// organization row so no lifecycle transition commits under the Work.
func TestRequireCredentialEpochFencesTheExactObservation(t *testing.T) {
	f := newOrgFixture(t)
	f.create(t, "org-test-basic")
	installCredentialAuthority(t, f)
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	epochs := repository.CredentialAuthority()
	tenant := identity.TenantID("org-test-basic")
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='archived',version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	observed, err := epochs.ObserveCredentialEpoch(f.ctx, tenant, metadataOrganization)
	if err != nil || !observed.Retired() {
		t.Fatal("archived epoch", err)
	}
	if result, fence := runEpochFence(t, f, &epochFenceOwner{epochs: epochs, epoch: observed}, tenant); fence != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact observation was not admitted", fence, result.Outcome)
	}
	changed := func(change func(*credentialauthority.CredentialEpoch)) credentialauthority.CredentialEpoch {
		e := observed
		change(&e)
		return e
	}
	for name, epoch := range map[string]credentialauthority.CredentialEpoch{
		"state":          changed(func(e *credentialauthority.CredentialEpoch) { e.State = organization.LifecycleActive }),
		"version":        changed(func(e *credentialauthority.CredentialEpoch) { e.Version++ }),
		"epoch":          changed(func(e *credentialauthority.CredentialEpoch) { e.CredentialVersion++ }),
		"missing-row":    changed(func(e *credentialauthority.CredentialEpoch) { e.OrganizationID = "absent-organization" }),
		"foreign-tenant": changed(func(e *credentialauthority.CredentialEpoch) { e.TenantID = "other-tenant" }),
	} {
		result, fence := runEpochFence(t, f, &epochFenceOwner{epochs: epochs, epoch: epoch}, tenant)
		if !errors.As(fence, &identity.ForbiddenError{}) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatalf("%s observation passed the fence: %v outcome=%d", name, fence, result.Outcome)
		}
	}
	// While the Work holds the fence, a lifecycle UPDATE on another connection
	// cannot take the row lock; after the Work ends it commits normally.
	blocked := &epochFenceOwner{epochs: epochs, epoch: observed, during: func(ctx context.Context) error {
		conn, err := f.pool.Raw().Acquire(ctx)
		if err != nil {
			return err
		}
		defer conn.Release()
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout='300ms'`); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE organization.organizations SET state='active',version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(metadataOrganization))
		return err
	}}
	if result, fence := runEpochFence(t, f, blocked, tenant); fence != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("blocking probe Work did not commit", fence, result.Outcome)
	}
	var pg *pgconn.PgError
	if !errors.As(blocked.probe, &pg) || pg.Code != "55P03" {
		t.Fatal("lifecycle UPDATE did not wait for the fenced Work", blocked.probe)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='active',version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(metadataOrganization)); err != nil {
		t.Fatal("lifecycle UPDATE after the Work ended", err)
	}
}
