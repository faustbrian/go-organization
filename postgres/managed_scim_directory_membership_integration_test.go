//go:build integration

package postgres_test

import (
	"context"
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
)

type managedSCIMMembershipOwner struct {
	repository        *organizationpg.Repository
	descriptor        *kernel.ContributorDescriptor
	operation         *identity.FeatureOperation
	input             organizationpg.DirectoryMembershipInput
	update            organizationpg.DirectoryMembershipUpdate
	boundUpdate       *organizationpg.DirectoryMembershipUpdate
	effect            organizationpg.DirectoryMembershipEffect
	command           identity.Command
	projectionVersion uint64
	denyFinal         bool
	grantBeforeFinal  bool
	recordSuccessor   bool
	applyCalls        int
}

func (p *managedSCIMMembershipOwner) Descriptor() kernel.ContributorDescriptor {
	if p.descriptor != nil {
		return *p.descriptor
	}
	return kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed", Version: 1}
}

func (p *managedSCIMMembershipOwner) FeatureOperations() []identity.FeatureOperation {
	if p.operation != nil {
		return []identity.FeatureOperation{*p.operation}
	}
	return []identity.FeatureOperation{{Owner: "scim", OperationID: "identity.scim.user-delete", SchemaID: "identity.scim.user-delete.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}}
}

func (p *managedSCIMMembershipOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Lifecycle == nil || plan.Lifecycle.BeforeVersion != p.projectionVersion || plan.Lifecycle.AfterVersion != p.projectionVersion+1 {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *managedSCIMMembershipOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	locked, err := p.repository.LockDirectoryMembershipUpdate(ctx, w, p, c, p.update)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.effect, err = p.repository.ApplyDirectoryMembershipUpdate(ctx, w, p, c, p.update, locked)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.recordSuccessor {
		if err := p.repository.RecordDirectoryMembershipSuccessor(ctx, w, p, c, p.effect); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if p.grantBeforeFinal {
		s := p.input.Source
		_, err := w.Exec(ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,$3,$4::numeric,$5,$6,$7,1,true)`, string(s.TenantID), string(s.OrganizationID), string(s.UserID), strconv.FormatUint(p.input.MemberVersion, 10), string(s.ProviderID), string(s.ConnectionID), string(s.ResourceID))
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.projectionVersion, AfterVersion: p.projectionVersion + 1}, nil
}

func (p *managedSCIMMembershipOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.denyFinal {
		return identity.ForbiddenError{}
	}
	if err := p.repository.RequireDirectoryMembershipEffect(ctx, w, p, c, p.update, p.effect); err != nil {
		return err
	}
	return p.repository.RequireDirectoryMembershipSourceOwner(ctx, w, p, c, p.input.Source, p.input.Organization, p.effect)
}

func (*managedSCIMMembershipOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func managedSCIMMembershipWork(t *testing.T, f *orgFixture, p *managedSCIMMembershipOwner) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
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
	correlation, event := "managed-scim-delete", "scim.user_deleted.v1"
	if op.OperationID == "identity.scim.user-patch" {
		correlation, event = "managed-scim-deactivation", "identity.scim.user_patched.v1"
	} else if op.OperationID == "identity.scim.user-replace" {
		correlation, event = "managed-scim-replace-deactivation", "identity.scim.user_replaced.v1"
	}
	binding := identity.CommandBinding{CommandID: commandID(t), TenantID: p.input.Source.TenantID, UserID: p.input.Source.UserID, ActorID: p.input.ActorID, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, PolicyID: "directory", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: correlation, RecordID: string(p.input.Source.ResourceID)}
	field, err := p.update.Field()
	if p.boundUpdate != nil {
		field, err = p.boundUpdate.Field()
	}
	if err != nil {
		t.Fatal(err)
	}
	fields := []identity.FeatureField{field}
	var userUpdate *kernel.SCIMUserUpdatePlan
	if op.OperationID == "identity.scim.user-patch" || op.OperationID == "identity.scim.user-replace" {
		schema := identity.AttributeSchema{ID: "scim-test-fields", Version: 1, Fields: []identity.FieldPolicy{{Name: "display", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1}}}
		prepared, err := kernel.SCIMUserUpdateFields(kernel.SCIMUserUpdateIntent{Binding: binding, SchemaID: schema.ID, SchemaVersion: schema.Version, ExpectedVersion: 1}, schema)
		if err != nil {
			t.Fatal(err)
		}
		fields = append(fields, prepared...)
		userUpdate = &kernel.SCIMUserUpdatePlan{ExpectedVersion: 1}
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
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
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SCIMUserUpdate: userUpdate, SubjectType: subject, Lifecycle: &kernel.LifecyclePlan{EventType: event, BeforeVersion: p.projectionVersion, AfterVersion: p.projectionVersion + 1}, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, p.command, plan
}

func TestManagedSCIMMembershipReplaceDeactivationOriginalWork(t *testing.T) {
	replace := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.user-replace", SchemaID: "identity.scim.user-replace.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	owner := kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim", Version: 1}
	for _, scenario := range []string{"last-source", "other-source", "local", "final-denial", "outbox-failure"} {
		t.Run(scenario, func(t *testing.T) {
			const tenant = "org-test-basic"
			f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 305}, organizationpg.DirectoryMembershipMigrationSource{Version: 306})
			f.create(t, tenant)
			f.add(t, tenant, "member", organization.RoleMember, 1)
			store, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			source := organizationpg.DirectoryMembershipSource{TenantID: tenant, OrganizationID: metadataOrganization, UserID: "member", ProviderID: "provider-one", ConnectionID: "connection-one", ResourceID: "resource-one"}
			if scenario != "local" {
				if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,'member',1,'provider-one','connection-one','resource-one',7,true)`, tenant, metadataOrganization); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "other-source" {
				if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,'member',1,'other-provider','other-connection','other-resource',4,true)`, tenant, metadataOrganization); err != nil {
					t.Fatal(err)
				}
			}
			before, err := store.ObserveManagedSCIMDirectoryMembership(f.ctx, source)
			if err != nil {
				t.Fatal(err)
			}
			org, err := store.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization})
			if err != nil {
				t.Fatal(err)
			}
			input := organizationpg.DirectoryMembershipInput{Source: source, ActorID: "directory-service", Organization: org, MemberVersion: before.Member.Version, MemberAuthorizationVersion: before.Member.AuthorizationVersion, ExpectedVersion: before.ContributionVersion, Action: organizationpg.DirectoryMembershipWithdraw}
			update, err := organizationpg.NewManagedSCIMMembershipReplaceDeactivation(input, before.ContributionActive, 31)
			if err != nil {
				t.Fatal(err)
			}
			field, err := update.Field()
			if err != nil {
				t.Fatal(err)
			}
			for _, constructor := range []func(organizationpg.DirectoryMembershipInput, bool, uint64) (organizationpg.DirectoryMembershipUpdate, error){organizationpg.NewManagedSCIMMembershipWithdrawal, organizationpg.NewManagedSCIMMembershipDeactivation} {
				previous, err := constructor(input, before.ContributionActive, 31)
				if err != nil {
					t.Fatal(err)
				}
				previousField, err := previous.Field()
				if err != nil || reflect.DeepEqual(field, previousField) {
					t.Fatal("Replace deactivation must retain a distinct command commitment", err)
				}
			}
			p := &managedSCIMMembershipOwner{repository: store, input: input, update: update, projectionVersion: 31, operation: &replace, descriptor: &owner, denyFinal: scenario == "final-denial"}
			coordinator, command, plan := managedSCIMMembershipWork(t, f, p)
			if scenario == "outbox-failure" {
				if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION organization.reject_replace_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'controlled Replace rollback'; END $$; CREATE TRIGGER reject_replace_lifecycle BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION organization.reject_replace_lifecycle()`); err != nil {
					t.Fatal(err)
				}
			}
			got, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
			rollback := scenario == "final-denial" || scenario == "outbox-failure"
			if rollback {
				if err == nil || got.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("failed Replace retained a committed result", got.Outcome, err)
				}
			} else {
				if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Feature == nil || got.Feature.Operation != replace || got.Feature.BeforeVersion != 31 || got.Feature.AfterVersion != 32 {
					t.Fatal("Replace deactivation did not commit its original projection lifecycle", got.Outcome, err)
				}
				wantOrganizationVersion := org.Version
				if scenario == "last-source" {
					wantOrganizationVersion++
				}
				if version, ok := p.effect.ManagedSCIMOrganizationVersion(); !ok || version != wantOrganizationVersion {
					t.Fatal("Replace effect lost the exact provisional organization version", version, ok)
				}
				replay, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
				if err != nil || !reflect.DeepEqual(got, replay) || p.applyCalls != 1 {
					t.Fatal("Replace replay repeated the original membership effect", err, p.applyCalls)
				}
			}
			after, err := store.ObserveManagedSCIMDirectoryMembership(f.ctx, source)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "last-source" {
				if after.Member.Active || after.Member.Version != before.Member.Version+1 || after.Member.AuthorizationVersion != before.Member.AuthorizationVersion+1 {
					t.Fatal("Replace did not remove the last exact directory membership source")
				}
			} else if after.Member != before.Member {
				t.Fatal("Replace changed local, other-source or rolled-back membership", scenario)
			}
			if scenario == "local" {
				if after != before {
					t.Fatal("Replace adopted or changed local membership")
				}
			} else {
				var active bool
				var version string
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,version::text FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id='member' AND member_version=1 AND provider_id='provider-one' AND connection_id='connection-one' AND resource_id='resource-one'`, tenant, metadataOrganization).Scan(&active, &version); err != nil {
					t.Fatal(err)
				}
				wantVersion := "8"
				if rollback {
					wantVersion = "7"
				}
				if active != rollback || version != wantVersion {
					t.Fatal("Replace did not atomically retire or roll back its exact source", active, version)
				}
			}
			if scenario == "other-source" {
				other := source
				other.ProviderID, other.ConnectionID, other.ResourceID = "other-provider", "other-connection", "other-resource"
				retained, err := store.ObserveManagedSCIMDirectoryMembership(f.ctx, other)
				if err != nil || !retained.ContributionActive || retained.ContributionVersion != 4 || retained.Member != before.Member {
					t.Fatal("Replace changed another directory source", err)
				}
			}
			current, err := store.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization})
			wantVersion := org.Version
			if scenario == "last-source" {
				wantVersion++
			}
			if err != nil || current.Version != wantVersion || current.CredentialVersion != org.CredentialVersion {
				t.Fatal("Replace changed or failed to roll back organization authority", err)
			}
			if rollback {
				var audits, outboxes int
				feature, _ := command.Feature()
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.command_id=$1 AND a.outcome=1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, string(feature.Binding.CommandID)).Scan(&audits, &outboxes); err != nil || audits != 0 || outboxes != 0 {
					t.Fatal("failed Replace retained successful audit or lifecycle effects", err, audits, outboxes)
				}
			}
		})
	}
}

func TestManagedSCIMMembershipWithdrawalOriginalWork(t *testing.T) {
	for _, scenario := range []string{"absent", "local", "last-source", "other-source", "retired", "replaced", "other-resource", "late-grant", "grant-before-final", "late-denial", "wrong-projection", "wrong-source-state"} {
		t.Run(scenario, func(t *testing.T) {
			const tenant = "org-test-basic"
			f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 305}, organizationpg.DirectoryMembershipMigrationSource{Version: 306})
			f.create(t, tenant)
			store, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			source := organizationpg.DirectoryMembershipSource{TenantID: tenant, OrganizationID: metadataOrganization, UserID: "member", ProviderID: "provider-one", ConnectionID: "connection-one", ResourceID: "resource-one"}
			if scenario != "absent" {
				f.add(t, tenant, "member", organization.RoleMember, 1)
			}
			seedGrant := func(resource string, active bool) {
				t.Helper()
				if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,$3,1,$4,$5,$6,7,$7)`, tenant, metadataOrganization, "member", "provider-one", "connection-one", resource, active); err != nil {
					t.Fatal(err)
				}
			}
			switch scenario {
			case "last-source", "other-source", "replaced", "late-denial", "wrong-projection", "wrong-source-state":
				seedGrant("resource-one", true)
			case "retired":
				seedGrant("resource-one", false)
			case "other-resource":
				seedGrant("another-resource", true)
			}
			if scenario == "replaced" {
				if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET version=2,role='administrator' WHERE tenant_id=$1 AND organization_id=$2 AND user_id='member'`, tenant, metadataOrganization); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "other-source" {
				if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,'member',1,'other-provider','other-connection','other-resource',1,true)`, tenant, metadataOrganization); err != nil {
					t.Fatal(err)
				}
			}
			observed, err := store.ObserveManagedSCIMDirectoryMembership(f.ctx, source)
			if err != nil {
				t.Fatal(err)
			}
			org, err := store.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization})
			if err != nil {
				t.Fatal(err)
			}
			input := organizationpg.DirectoryMembershipInput{Source: source, ActorID: "directory-service", Organization: org, MemberVersion: observed.Member.Version, MemberAuthorizationVersion: observed.Member.AuthorizationVersion, ExpectedVersion: observed.ContributionVersion, Action: organizationpg.DirectoryMembershipWithdraw}
			update, err := organizationpg.NewManagedSCIMMembershipWithdrawal(input, observed.ContributionActive, 31)
			if err != nil {
				t.Fatal(err)
			}
			p := &managedSCIMMembershipOwner{repository: store, input: input, update: update, projectionVersion: 31, denyFinal: scenario == "late-denial", grantBeforeFinal: scenario == "grant-before-final"}
			if scenario == "wrong-projection" {
				p.projectionVersion = 32
			}
			if scenario == "wrong-source-state" {
				other, err := organizationpg.NewManagedSCIMMembershipWithdrawal(input, false, 31)
				if err != nil {
					t.Fatal(err)
				}
				p.boundUpdate = &other
			}
			coordinator, command, plan := managedSCIMMembershipWork(t, f, p)
			if scenario == "late-grant" {
				seedGrant("resource-one", true)
			}
			got, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
			if scenario == "late-grant" || scenario == "grant-before-final" || scenario == "late-denial" || scenario == "wrong-projection" || scenario == "wrong-source-state" {
				if err == nil || got.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("stale absence or final denial committed", got.Outcome, err)
				}
			} else {
				if err != nil || got.Outcome != identity.CommitOutcomeCommitted || got.Feature == nil || got.Feature.BeforeVersion != 31 || got.Feature.AfterVersion != 32 {
					t.Fatal("managed SCIM original projection lifecycle failed", got.Outcome, err)
				}
				wantOrganizationVersion := org.Version
				if scenario == "last-source" {
					wantOrganizationVersion++
				}
				if version, ok := p.effect.ManagedSCIMOrganizationVersion(); !ok || version != wantOrganizationVersion {
					t.Fatal("managed effect did not retain its exact organization successor", version, ok, wantOrganizationVersion)
				}
				replay, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
				if err != nil || !reflect.DeepEqual(got, replay) || p.applyCalls != 1 {
					t.Fatal("original SCIM receipt did not replay", err)
				}
			}
			after, err := store.ObserveManagedSCIMDirectoryMembership(f.ctx, source)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "last-source" {
				if after.Member.Active || after.Member.Version != observed.Member.Version+1 || after.Member.AuthorizationVersion != observed.Member.AuthorizationVersion+1 {
					t.Fatal("last source did not revoke exact scoped membership")
				}
			} else if after.Member != observed.Member {
				t.Fatal("unrelated or rollback membership changed", scenario)
			}
			if scenario == "grant-before-final" && (after.ContributionVersion != 0 || after.ContributionActive) {
				t.Fatal("denied final source race escaped rollback")
			}
			var active bool
			var contributionVersion string
			if scenario == "last-source" || scenario == "other-source" || scenario == "late-denial" {
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT active,version::text FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id='member' AND member_version=1 AND provider_id='provider-one' AND connection_id='connection-one'`, tenant, metadataOrganization).Scan(&active, &contributionVersion); err != nil {
					t.Fatal(err)
				}
				wantActive, wantVersion := scenario == "late-denial", "8"
				if wantActive {
					wantVersion = "7"
				}
				if active != wantActive || contributionVersion != wantVersion {
					t.Fatal("exact contribution was not atomically retired or restored", active, contributionVersion)
				}
			}
		})
	}
}

func TestManagedSCIMOrganizationVersionRejectsZeroAndLegacyEffects(t *testing.T) {
	if version, ok := (organizationpg.DirectoryMembershipEffect{}).ManagedSCIMOrganizationVersion(); ok || version != 0 {
		t.Fatal("zero effect exposed organization metadata", version, ok)
	}
	const tenant = "org-test-basic"
	f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 305}, organizationpg.DirectoryMembershipMigrationSource{Version: 306})
	f.create(t, tenant)
	store, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	org, err := store.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization})
	if err != nil {
		t.Fatal(err)
	}
	source := organizationpg.DirectoryMembershipSource{TenantID: tenant, OrganizationID: metadataOrganization, UserID: "member", ProviderID: "provider-one", ConnectionID: "connection-one", ResourceID: "resource-one"}
	input := organizationpg.DirectoryMembershipInput{Source: source, ActorID: "directory-service", Organization: org, User: identity.User{TenantID: tenant, ID: "member", Status: identity.StatusActive, Version: 1}, Action: organizationpg.DirectoryMembershipGrant, MaximumMembers: 20, MaximumPerUser: 10}
	owner := &directoryMembershipWorkOwner{repository: store}
	coordinator, command, plan := directoryMembershipNativeWork(t, f, owner, input)
	got, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
	if err != nil || got.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("legacy source setup did not commit", got.Outcome, err)
	}
	if version, ok := owner.effect.ManagedSCIMOrganizationVersion(); ok || version != 0 {
		t.Fatal("legacy effect exposed managed organization metadata", version, ok)
	}
}
