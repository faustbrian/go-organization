//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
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
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestManagedSCIMMembershipSuccessorMigrationPreservesLegacyAndBoundsLock(t *testing.T) {
	f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 305}, organizationpg.DirectoryMembershipMigrationSource{Version: 306}, organizationpg.DirectoryMembershipSuccessorMigrationSource{Version: 307}, organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 308})
	f.create(t, "org-test-basic")
	readEffects := func() string {
		t.Helper()
		var data string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id)::text FROM organization.command_effects e`).Scan(&data); err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := readEffects()
	steps, err := (organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: 309}).Load(f.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal(err)
	}
	blocker, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(f.ctx)
	if _, err := blocker.Exec(f.ctx, `LOCK TABLE organization.command_effects IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	apply := func() error {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(f.ctx)
		if _, err := tx.Exec(f.ctx, steps[0].UpSQL()); err != nil {
			return err
		}
		return tx.Commit(f.ctx)
	}
	var lock *pgconn.PgError
	if err := apply(); !errors.As(err, &lock) || lock.Code != "55P03" {
		t.Fatal("constraint expansion did not stop at its lock budget", err)
	}
	if err := blocker.Rollback(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := apply(); err != nil {
		t.Fatal("bounded expansion retry failed", err)
	}
	if readEffects() != before {
		t.Fatal("forward constraint expansion changed retained effects")
	}
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
}

type managedSCIMSuccessorOwner struct {
	managedSCIMMembershipOwner
	record bool
	work   kernel.Work
}

func (p *managedSCIMSuccessorOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	p.work = w
	locked, err := p.repository.LockDirectoryMembershipUpdate(ctx, w, p, c, p.update)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.effect, err = p.repository.ApplyDirectoryMembershipUpdate(ctx, w, p, c, p.update, locked)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.record {
		if err := p.repository.RecordDirectoryMembershipSuccessor(ctx, w, p, c, p.effect); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.projectionVersion, AfterVersion: p.projectionVersion + 1}, nil
}

func (p *managedSCIMSuccessorOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.denyFinal {
		return identity.ForbiddenError{}
	}
	if err := p.repository.RequireDirectoryMembershipEffect(ctx, w, p, c, p.update, p.effect); err != nil {
		return err
	}
	return p.repository.RequireDirectoryMembershipSourceOwner(ctx, w, p, c, p.input.Source, p.input.Organization, p.effect)
}

func managedSCIMSuccessorWork(t *testing.T, f *orgFixture, p *managedSCIMSuccessorOwner) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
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
	coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x55}}, QueryPolicy: &kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	op := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID(t), TenantID: p.input.Source.TenantID, UserID: p.input.Source.UserID, ActorID: p.input.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, PolicyID: "directory", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "managed-scim-bulk-parent", RecordID: string(p.input.Source.ResourceID)}
	field, err := p.update.Field()
	if err != nil {
		t.Fatal(err)
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{field}})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "scim_user"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": subject, "aggregate.id": binding.RecordID, "aggregate.before_version": strconv.FormatUint(p.projectionVersion, 10), "aggregate.after_version": strconv.FormatUint(p.projectionVersion+1, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &kernel.LifecyclePlan{EventType: "scim.user_deleted.v1", BeforeVersion: p.projectionVersion, AfterVersion: p.projectionVersion + 1}, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, p.command, plan
}

func newManagedSCIMSuccessorFixture(t *testing.T) directorySuccessorFixture {
	t.Helper()
	f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 305}, organizationpg.DirectoryMembershipMigrationSource{Version: 306}, organizationpg.DirectoryMembershipSuccessorMigrationSource{Version: 307}, organizationpg.DirectoryTeamRoleSuccessorMigrationSource{Version: 308}, organizationpg.ManagedSCIMMembershipSuccessorMigrationSource{Version: 309})
	f.create(t, "org-test-basic")
	store, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return directorySuccessorFixture{fixture: f, store: store, source: organizationpg.DirectoryMembershipSource{TenantID: "org-test-basic", OrganizationID: metadataOrganization, UserID: "member", ProviderID: "provider-one", ConnectionID: "connection-one", ResourceID: "resource-one"}}
}

func prepareManagedSCIMSuccessor(t *testing.T, f directorySuccessorFixture, source organizationpg.DirectoryMembershipSource, record bool) (*managedSCIMSuccessorOwner, *kernel.Coordinator, identity.Command, kernel.CommandPlan) {
	t.Helper()
	observed, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	original, err := f.store.ObserveCredentialAuthority(f.fixture.ctx, organization.CredentialAuthorityQuery{TenantID: source.TenantID, OrganizationID: source.OrganizationID})
	if err != nil {
		t.Fatal(err)
	}
	input := organizationpg.DirectoryMembershipInput{Source: source, ActorID: "directory-service", Organization: original, MemberVersion: observed.Member.Version, MemberAuthorizationVersion: observed.Member.AuthorizationVersion, ExpectedVersion: observed.ContributionVersion, Action: organizationpg.DirectoryMembershipWithdraw}
	update, err := organizationpg.NewManagedSCIMMembershipWithdrawal(input, observed.ContributionActive, 31)
	if err != nil {
		t.Fatal(err)
	}
	owner := &managedSCIMSuccessorOwner{managedSCIMMembershipOwner: managedSCIMMembershipOwner{repository: f.store, input: input, update: update, projectionVersion: 31}, record: record}
	coordinator, command, plan := managedSCIMSuccessorWork(t, f.fixture, owner)
	return owner, coordinator, command, plan
}

func commitManagedSCIMSuccessor(t *testing.T, f directorySuccessorFixture, source organizationpg.DirectoryMembershipSource) (organization.CredentialAuthorityObservation, identity.CommandResult, *managedSCIMSuccessorOwner) {
	t.Helper()
	owner, coordinator, command, plan := prepareManagedSCIMSuccessor(t, f, source, true)
	receipt, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("managed original Work did not commit", receipt.Outcome, err)
	}
	recovered := f.recoverReceipt(t, receipt.Binding)
	if !reflect.DeepEqual(recovered, receipt) {
		t.Fatal("authenticated recovery changed original receipt")
	}
	return owner.input.Organization, recovered, owner
}

func TestManagedSCIMMembershipSuccessorAnchorsOriginalChainAfterRestart(t *testing.T) {
	f := newManagedSCIMSuccessorFixture(t)
	_, _ = f.commit(t, f.source, false)
	second := f.source
	second.UserID, second.ResourceID = "second", "resource-second"
	_, _ = f.commit(t, second, false)
	// An absent User child is a real committed projection transition but
	// preserves the organization version, just like ordinary Group work.
	absent := f.source
	absent.UserID, absent.ResourceID = "outsider", "resource-absent"
	original, first, owner := commitManagedSCIMSuccessor(t, f, f.source)
	_, middle, _ := commitManagedSCIMSuccessor(t, f, absent)
	_, last, _ := commitManagedSCIMSuccessor(t, f, second)
	current := f.authorizedCurrentOwner(t)
	if current.Version != original.Version+2 {
		t.Fatal("fixture did not include both effective removals")
	}
	restarted, err := organizationpg.NewRepository(f.fixture.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	f.store = restarted
	children := make([]organizationpg.DirectorySourceCommittedChild, 3)
	for i, entry := range []struct {
		source  organizationpg.DirectoryMembershipSource
		receipt identity.CommandResult
	}{{f.source, first}, {absent, middle}, {second, last}} {
		children[i], err = organizationpg.NewManagedSCIMDirectoryCommittedChild(entry.source, entry.receipt)
		if err != nil {
			t.Fatal("exact managed receipt denied", err)
		}
	}
	want := original
	want.Version = current.Version
	got, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, original, current, children)
	if err != nil || got != want {
		t.Fatal("anchored original authority was not recovered unchanged", got, err)
	}
	if err := f.store.RecordDirectoryMembershipSuccessor(f.fixture.ctx, owner.work, owner, owner.command, owner.effect); err == nil {
		t.Fatal("closed Work wrote another effect")
	}
	for _, mode := range []string{"omitted-first", "reordered", "duplicate", "zero-child", "empty", "over-bound", "original-version", "credential-version", "current-credential", "expired-original", "expired-current"} {
		t.Run(mode, func(t *testing.T) {
			start, end := original, current
			changed := append([]organizationpg.DirectorySourceCommittedChild(nil), children...)
			switch mode {
			case "omitted-first":
				changed = changed[1:]
			case "reordered":
				changed[0], changed[2] = changed[2], changed[0]
			case "duplicate":
				changed[1] = changed[0]
			case "zero-child":
				changed[1] = organizationpg.DirectorySourceCommittedChild{}
			case "empty":
				changed = nil
			case "over-bound":
				changed = make([]organizationpg.DirectorySourceCommittedChild, 1001)
			case "original-version":
				start.Version++
			case "credential-version":
				start.CredentialVersion++
			case "current-credential":
				end.CredentialVersion++
			case "expired-original":
				start.ReadStartedAt = start.ReadStartedAt.Add(-time.Minute)
				start.VerifiedAt = start.VerifiedAt.Add(-time.Minute)
				start.ValidUntil = start.ValidUntil.Add(-time.Minute)
			case "expired-current":
				end.ReadStartedAt = end.ReadStartedAt.Add(-time.Minute)
				end.VerifiedAt = end.VerifiedAt.Add(-time.Minute)
				end.ValidUntil = end.ValidUntil.Add(-time.Minute)
			}
			if result, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, start, end, changed); err == nil || result != (organization.CredentialAuthorityObservation{}) {
				t.Fatal("unproven chain returned original authority", err)
			}
		})
	}
	// A fresh current observation is not permission to absorb unrelated changes.
	f.fixture.add(t, string(f.source.TenantID), "outsider", organization.RoleMember, current.Version)
	ahead := f.authorizedCurrentOwner(t)
	for _, end := range []organization.CredentialAuthorityObservation{current, ahead} {
		if result, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, original, end, children); err == nil || result != (organization.CredentialAuthorityObservation{}) {
			t.Fatal("unrelated authority advance was absorbed", err)
		}
	}
}

func TestManagedSCIMMembershipSuccessorRejectsChangedReceiptsAndSources(t *testing.T) {
	f := newManagedSCIMSuccessorFixture(t)
	original, receipt, _ := commitManagedSCIMSuccessor(t, f, f.source)
	current := f.authorizedCurrentOwner(t)
	for _, mode := range []string{"provider", "connection", "organization", "resource", "tenant", "user", "actor", "correlation", "command", "transition", "unknown", "no-audit", "wrong-schema", "wrong-operation"} {
		t.Run(mode, func(t *testing.T) {
			source, changed := f.source, receipt
			feature := *receipt.Feature
			changed.Feature = &feature
			switch mode {
			case "provider":
				source.ProviderID = "other-provider"
			case "connection":
				source.ConnectionID = "other-connection"
			case "organization":
				source.OrganizationID = "other-organization"
			case "resource":
				source.ResourceID = "other-resource"
			case "tenant":
				source.TenantID = "org-test-scope"
			case "user":
				source.UserID = "outsider"
			case "actor":
				changed.Binding.ActorID = "other-service"
			case "correlation":
				changed.Binding.CorrelationID = "other-parent"
			case "command":
				changed.Binding.CommandID = commandID(t)
			case "transition":
				changed.Feature.BeforeVersion++
				changed.Feature.AfterVersion++
			case "unknown":
				changed.Outcome = identity.CommitOutcomeUnknown
			case "no-audit":
				changed.AuditEventID = ""
			case "wrong-schema":
				changed.Feature.Operation.SchemaID = "identity.scim.user-delete.native-v1"
				changed.Binding.SchemaID = changed.Feature.Operation.SchemaID
			case "wrong-operation":
				changed.Feature.Operation.OperationID = "identity.scim.user-patch"
				changed.Binding.OperationID = changed.Feature.Operation.OperationID
			}
			child, err := organizationpg.NewManagedSCIMDirectoryCommittedChild(source, changed)
			if err == nil {
				if result, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, original, current, []organizationpg.DirectorySourceCommittedChild{child}); err == nil || result != (organization.CredentialAuthorityObservation{}) {
					t.Fatal("changed source or receipt gained authority", err)
				}
			}
		})
	}
}

func TestManagedSCIMMembershipSuccessorRequiresRecordedCommittedEffect(t *testing.T) {
	for _, mode := range []string{"unrecorded", "final-denial"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedSCIMSuccessorFixture(t)
			_, _ = f.commit(t, f.source, false)
			owner, coordinator, command, plan := prepareManagedSCIMSuccessor(t, f, f.source, mode != "unrecorded")
			owner.denyFinal = mode == "final-denial"
			receipt, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
			if mode == "final-denial" {
				if err == nil || receipt.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("final denial committed")
				}
				var effects int
				spec, _ := command.Feature()
				if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT count(*) FROM organization.command_effects WHERE command_id=$1`, string(spec.Binding.CommandID)).Scan(&effects); err != nil || effects != 0 {
					t.Fatal("denied Work retained successor effect", effects, err)
				}
				return
			}
			if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("unrecorded original Work failed", err)
			}
			child, err := organizationpg.NewManagedSCIMDirectoryCommittedChild(f.source, f.recoverReceipt(t, receipt.Binding))
			if err != nil {
				t.Fatal(err)
			}
			if result, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, owner.input.Organization, f.authorizedCurrentOwner(t), []organizationpg.DirectorySourceCommittedChild{child}); err == nil || result != (organization.CredentialAuthorityObservation{}) {
				t.Fatal("receipt alone supplied missing domain effect", err)
			}
		})
	}
}
