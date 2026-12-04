//go:build integration

package postgres_test

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/pgconn"
)

func applyManagedSCIMPatchSuccessorMigration(t *testing.T, f directorySuccessorFixture) {
	t.Helper()
	steps, err := (organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 311}).Load(f.fixture.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load optional PATCH successor expansion", err)
	}
	tx, err := f.fixture.pool.Raw().Begin(f.fixture.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.fixture.ctx)
	if _, err := tx.Exec(f.fixture.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("apply optional PATCH successor expansion", err)
	}
	if err := tx.Commit(f.fixture.ctx); err != nil {
		t.Fatal(err)
	}
}

func prepareManagedSCIMPatchSuccessor(t *testing.T, f directorySuccessorFixture, source organizationpg.DirectoryMembershipSource) (*managedSCIMMembershipOwner, *kernel.Coordinator, identity.Command, kernel.CommandPlan) {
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
	update, err := organizationpg.NewManagedSCIMMembershipDeactivation(input, observed.ContributionActive, 31)
	if err != nil {
		t.Fatal(err)
	}
	patch := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.user-patch", SchemaID: "identity.scim.user-patch.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	descriptor := kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim", Version: 1}
	owner := &managedSCIMMembershipOwner{repository: f.store, input: input, update: update, projectionVersion: 31, operation: &patch, descriptor: &descriptor, recordSuccessor: true}
	coordinator, command, plan := managedSCIMMembershipWork(t, f.fixture, owner)
	return owner, coordinator, command, plan
}

func TestManagedSCIMMembershipPatchSuccessorMigrationPreservesInstalledHistoryAndBoundsLock(t *testing.T) {
	f := newManagedSCIMSuccessorFixture(t)
	_, _ = f.commit(t, f.source, false)
	original, deleted, _ := commitManagedSCIMSuccessor(t, f, f.source)
	applyManagedSCIMReplaceSuccessorMigration(t, f)
	second := f.source
	second.UserID, second.ResourceID = "second", "resource-second"
	_, _ = f.commit(t, second, false)
	_, coordinator, command, plan := prepareManagedSCIMReplaceSuccessor(t, f, second)
	replaced, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
	if err != nil || replaced.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("populate installed PUT successor history", err)
	}
	readEffects := func() string {
		t.Helper()
		var effects string
		if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id)::text FROM organization.command_effects e`).Scan(&effects); err != nil {
			t.Fatal(err)
		}
		return effects
	}
	before := readEffects()
	steps, err := (organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 311}).Load(f.fixture.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load forward PATCH expansion", err)
	}
	blocker, err := f.fixture.pool.Raw().Begin(f.fixture.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(f.fixture.ctx)
	if _, err := blocker.Exec(f.fixture.ctx, `LOCK TABLE organization.command_effects IN ACCESS SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	tx, err := f.fixture.pool.Raw().Begin(f.fixture.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.fixture.ctx)
	_, err = tx.Exec(f.fixture.ctx, steps[0].UpSQL())
	var lock *pgconn.PgError
	if !errors.As(err, &lock) || lock.Code != "55P03" {
		t.Fatal("PATCH expansion did not stop at its lock budget", err)
	}
	if err := tx.Rollback(f.fixture.ctx); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Rollback(f.fixture.ctx); err != nil {
		t.Fatal(err)
	}
	applyManagedSCIMPatchSuccessorMigration(t, f)
	if readEffects() != before {
		t.Fatal("PATCH expansion rewrote installed legacy, DELETE or PUT effects")
	}
	var validated bool
	if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='organization.command_effects'::regclass AND conname='organization_directory_successor_scope'`).Scan(&validated); err != nil || validated {
		t.Fatal("metadata-only PATCH expansion scanned retained history", validated, err)
	}
	if _, err := organizationpg.NewManagedSCIMDirectoryCommittedChild(f.source, f.recoverReceipt(t, deleted.Binding)); err != nil {
		t.Fatal("installed DELETE receipt lost constructor compatibility", err)
	}
	if _, err := organizationpg.NewManagedSCIMDirectoryCommittedReplaceChild(second, f.recoverReceipt(t, replaced.Binding)); err != nil {
		t.Fatal("installed PUT receipt lost constructor compatibility", err)
	}
	if original.CredentialVersion != f.authorizedCurrentOwner(t).CredentialVersion {
		t.Fatal("expansion changed the credential epoch")
	}
	profiles := []string{"delete", "replace", "patch"}
	sources := make([]organizationpg.DirectoryMembershipSource, len(profiles))
	for i, profile := range profiles {
		source := f.source
		source.UserID, source.ResourceID = "outsider", organization.ID("resource-"+profile)
		source.ProviderID, source.ConnectionID = organization.ID("provider-"+profile), organization.ID("connection-"+profile)
		_, _ = f.commit(t, source, false)
		sources[i] = source
	}
	for i, profile := range profiles {
		source := sources[i]
		switch profile {
		case "delete":
			_, _, _ = commitManagedSCIMSuccessor(t, f, source)
		case "replace":
			_, coordinator, command, plan = prepareManagedSCIMReplaceSuccessor(t, f, source)
		case "patch":
			_, coordinator, command, plan = prepareManagedSCIMPatchSuccessor(t, f, source)
		}
		if profile != "delete" {
			if result, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("expanded constraint rejected admitted writer", profile, err)
			}
		}
	}
}

func TestManagedSCIMMembershipPatchSuccessorOriginalWork(t *testing.T) {
	for _, scenario := range []string{"last-source", "other-source"} {
		t.Run(scenario, func(t *testing.T) {
			f := newManagedSCIMSuccessorFixture(t)
			applyManagedSCIMReplaceSuccessorMigration(t, f)
			applyManagedSCIMPatchSuccessorMigration(t, f)
			_, _ = f.commit(t, f.source, false)
			other := f.source
			other.ProviderID, other.ConnectionID, other.ResourceID = "other-provider", "other-connection", "other-resource"
			if scenario == "other-source" {
				_, _ = f.commit(t, other, false)
			}
			before, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, f.source)
			if err != nil {
				t.Fatal(err)
			}
			owner, coordinator, command, plan := prepareManagedSCIMPatchSuccessor(t, f, f.source)
			original := owner.input.Organization
			receipt, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
			if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != owner.FeatureOperations()[0] || receipt.Feature.BeforeVersion != 31 || receipt.Feature.AfterVersion != 32 {
				t.Fatal("PATCH deactivation did not record its original successor Work", receipt.Outcome, err)
			}
			replay, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
			if err != nil || !reflect.DeepEqual(replay, receipt) || owner.applyCalls != 1 {
				t.Fatal("exact PATCH replay repeated original Work", owner.applyCalls, err)
			}
			wantVersion := original.Version
			if scenario == "last-source" {
				wantVersion++
			}
			var effects int
			if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT count(*) FROM organization.command_effects WHERE command_id=$1 AND operation='identity.scim.user-patch' AND before_version=31 AND after_version=32 AND directory_org_before=$2::numeric AND directory_org_after=$3::numeric AND directory_credential_version=$4::numeric`, string(receipt.Binding.CommandID), strconv.FormatUint(original.Version, 10), strconv.FormatUint(wantVersion, 10), strconv.FormatUint(original.CredentialVersion, 10)).Scan(&effects); err != nil || effects != 1 {
				t.Fatal("PATCH did not retain exactly one original organization effect", effects, err)
			}
			after, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, f.source)
			if err != nil || after.ContributionActive {
				t.Fatal("PATCH did not withdraw its exact source", err)
			}
			var sourceActive bool
			var sourceVersion string
			if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT active,version::text FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=$4::numeric AND provider_id=$5 AND connection_id=$6 AND resource_id=$7`, string(f.source.TenantID), string(f.source.OrganizationID), string(f.source.UserID), strconv.FormatUint(before.Member.Version, 10), string(f.source.ProviderID), string(f.source.ConnectionID), string(f.source.ResourceID)).Scan(&sourceActive, &sourceVersion); err != nil || sourceActive || sourceVersion != strconv.FormatUint(before.ContributionVersion+1, 10) {
				t.Fatal("PATCH did not retire the exact membership-incarnation grant", sourceActive, sourceVersion, err)
			}
			if scenario == "last-source" {
				if after.Member.Active || after.Member.Version != before.Member.Version+1 || after.Member.AuthorizationVersion != before.Member.AuthorizationVersion+1 {
					t.Fatal("last-source PATCH did not advance membership authority")
				}
			} else {
				retained, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, other)
				if err != nil || !retained.ContributionActive || retained.ContributionVersion != 1 || retained.Member != before.Member || after.Member != before.Member {
					t.Fatal("PATCH changed another source or its membership", err)
				}
			}
			restarted, err := organizationpg.NewRepository(f.fixture.pool, organizationpg.Config{MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			f.store = restarted
			recovered := f.recoverReceipt(t, receipt.Binding)
			if !reflect.DeepEqual(recovered, receipt) {
				t.Fatal("fresh kernel recovery changed the committed PATCH receipt")
			}
			child, err := organizationpg.NewManagedSCIMDirectoryCommittedPatchChild(f.source, recovered)
			if err != nil {
				t.Fatal("exact PATCH receipt did not construct a successor child", err)
			}
			for _, constructor := range []func(organizationpg.DirectoryMembershipSource, identity.CommandResult) (organizationpg.DirectorySourceCommittedChild, error){organizationpg.NewManagedSCIMDirectoryCommittedChild, organizationpg.NewManagedSCIMDirectoryCommittedReplaceChild} {
				if _, err := constructor(f.source, recovered); err == nil {
					t.Fatal("existing DELETE/PUT constructor widened to PATCH")
				}
			}
			current := f.authorizedCurrentOwner(t)
			want := original
			want.Version = wantVersion
			got, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, original, current, []organizationpg.DirectorySourceCommittedChild{child})
			if err != nil || got != want {
				t.Fatal("PATCH recovery changed the original deadline, credential or authority", got, err)
			}
			changedSource := f.source
			changedSource.ResourceID = "other-resource"
			if _, err := organizationpg.NewManagedSCIMDirectoryCommittedPatchChild(changedSource, recovered); err == nil {
				t.Fatal("PATCH receipt accepted another exact source")
			}
		})
	}
}

func TestManagedSCIMMembershipPatchSuccessorRollsBackFailedOriginalWork(t *testing.T) {
	for _, scenario := range []string{"final-denial", "outbox-failure", "missing-expansion", "operation-mismatch"} {
		t.Run(scenario, func(t *testing.T) {
			f := newManagedSCIMSuccessorFixture(t)
			applyManagedSCIMReplaceSuccessorMigration(t, f)
			if scenario != "missing-expansion" {
				applyManagedSCIMPatchSuccessorMigration(t, f)
			}
			_, _ = f.commit(t, f.source, false)
			before, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, f.source)
			if err != nil {
				t.Fatal(err)
			}
			owner, coordinator, command, plan := prepareManagedSCIMPatchSuccessor(t, f, f.source)
			owner.denyFinal = scenario == "final-denial"
			if scenario == "operation-mismatch" {
				owner.update, err = organizationpg.NewManagedSCIMMembershipReplaceDeactivation(owner.input, before.ContributionActive, 31)
				if err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "outbox-failure" {
				if _, err := f.fixture.pool.Raw().Exec(f.fixture.ctx, `CREATE FUNCTION organization.reject_patch_successor_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'controlled PATCH successor rollback'; END $$; CREATE TRIGGER reject_patch_successor_lifecycle BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION organization.reject_patch_successor_lifecycle()`); err != nil {
					t.Fatal(err)
				}
			}
			receipt, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
			if err == nil || receipt.Outcome != identity.CommitOutcomeNotCommitted || owner.applyCalls != 1 {
				t.Fatal("failed PATCH original Work did not roll back", receipt.Outcome, owner.applyCalls, err)
			}
			feature, _ := command.Feature()
			rawCommandID, err := base64.RawURLEncoding.Strict().DecodeString(string(feature.Binding.CommandID))
			if err != nil {
				t.Fatal(err)
			}
			var effects, audits, outboxes int
			if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT (SELECT count(*) FROM organization.command_effects WHERE command_id=$1),(SELECT count(*) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.command_id=$2 AND a.outcome=$3),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$2)`, string(feature.Binding.CommandID), rawCommandID, int16(audit.OutcomeSucceeded)).Scan(&effects, &audits, &outboxes); err != nil || effects != 0 || audits != 0 || outboxes != 0 {
				t.Fatal("failed PATCH retained successor, successful audit or lifecycle effects", effects, audits, outboxes, err)
			}
			after, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, f.source)
			if err != nil || after != before {
				t.Fatal("failed PATCH changed membership or its exact source", err)
			}
			current := f.authorizedCurrentOwner(t)
			if current.Version != owner.input.Organization.Version || current.CredentialVersion != owner.input.Organization.CredentialVersion {
				t.Fatal("failed PATCH retained an organization authority advance")
			}
		})
	}
}

type ordinaryManagedSCIMPatchOwner struct {
	*managedSCIMMembershipOwner
	after uint64
}

func (p *ordinaryManagedSCIMPatchOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Lifecycle == nil || plan.Lifecycle.BeforeVersion != p.projectionVersion || plan.Lifecycle.AfterVersion != p.after {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *ordinaryManagedSCIMPatchOwner) ApplyFeature(context.Context, kernel.Work, identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.projectionVersion, AfterVersion: p.after}, nil
}

func (*ordinaryManagedSCIMPatchOwner) CheckFeatureCommit(ctx context.Context, _ kernel.Work, _ identity.Command) error {
	return ctx.Err()
}

func ordinaryManagedSCIMPatchWork(t *testing.T, f directorySuccessorFixture, unchanged bool) (*ordinaryManagedSCIMPatchOwner, *kernel.Coordinator, identity.Command, kernel.CommandPlan) {
	t.Helper()
	base, _, command, plan := prepareManagedSCIMPatchSuccessor(t, f, f.source)
	feature, _ := command.Feature()
	var ordinaryFields []identity.FeatureField
	for _, field := range feature.Fields {
		if field.Name != "organization.directory-membership" {
			ordinaryFields = append(ordinaryFields, field)
		}
	}
	var err error
	command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: feature.Binding, Operation: feature.Operation, Fields: ordinaryFields})
	if err != nil {
		t.Fatal(err)
	}
	base.command = command
	owner := &ordinaryManagedSCIMPatchOwner{managedSCIMMembershipOwner: base, after: 32}
	if unchanged {
		owner.after = 31
		plan.Lifecycle.EventType, plan.Lifecycle.AfterVersion = "identity.scim.user_patch_noop.v1", 31
	}
	domain, err := kernel.NewRepository(f.fixture.pool, kernel.Config{MaximumDuration: time.Second})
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
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, owner})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.fixture.pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x55}}, QueryPolicy: &kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	binding, operation := feature.Binding, feature.Operation
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: operation.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "scim_user", ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": "scim_user", "aggregate.id": binding.RecordID, "aggregate.before_version": "31", "aggregate.after_version": strconv.FormatUint(owner.after, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, operation, "scim_user", record)
	if err != nil {
		t.Fatal(err)
	}
	plan.Audits[0].BindingDigest = digest
	plan, err = coordinator.PrepareCommandPlan(binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	return owner, coordinator, command, plan
}

func TestManagedSCIMMembershipPatchSuccessorRequiresRecordedAdvancingWithdrawal(t *testing.T) {
	for _, scenario := range []string{"ordinary", "unchanged", "unrecorded-deactivation", "standalone-without-expansion"} {
		t.Run(scenario, func(t *testing.T) {
			f := newManagedSCIMSuccessorFixture(t)
			applyManagedSCIMReplaceSuccessorMigration(t, f)
			if scenario != "standalone-without-expansion" {
				applyManagedSCIMPatchSuccessorMigration(t, f)
			}
			_, _ = f.commit(t, f.source, false)
			before, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, f.source)
			if err != nil {
				t.Fatal(err)
			}
			owner, coordinator, command, plan := prepareManagedSCIMPatchSuccessor(t, f, f.source)
			owner.recordSuccessor = false
			if scenario == "ordinary" || scenario == "unchanged" {
				var ordinary *ordinaryManagedSCIMPatchOwner
				ordinary, coordinator, command, plan = ordinaryManagedSCIMPatchWork(t, f, scenario == "unchanged")
				owner = ordinary.managedSCIMMembershipOwner
			}
			receipt, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
			if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("non-recording PATCH original Work did not commit", receipt.Outcome, err)
			}
			var effects int
			if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT count(*) FROM organization.command_effects WHERE command_id=$1`, string(receipt.Binding.CommandID)).Scan(&effects); err != nil || effects != 0 {
				t.Fatal("non-recording PATCH invented a successor effect", effects, err)
			}
			recovered := f.recoverReceipt(t, receipt.Binding)
			child, err := organizationpg.NewManagedSCIMDirectoryCommittedPatchChild(f.source, recovered)
			if scenario == "unchanged" {
				if receipt.Feature == nil || receipt.Feature.BeforeVersion != receipt.Feature.AfterVersion || err == nil {
					t.Fatal("unchanged PATCH acquired a successor child", err)
				}
			} else {
				if err != nil {
					t.Fatal("advancing PATCH structural receipt was invalid", err)
				}
				if result, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, owner.input.Organization, f.authorizedCurrentOwner(t), []organizationpg.DirectorySourceCommittedChild{child}); err == nil || result != (organization.CredentialAuthorityObservation{}) {
					t.Fatal("PATCH receipt without withdrawal evidence acquired authority", err)
				}
			}
			if scenario == "ordinary" || scenario == "unchanged" {
				after, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, f.source)
				if err != nil || after != before {
					t.Fatal("ordinary or unchanged PATCH changed membership", err)
				}
			}
		})
	}
}
