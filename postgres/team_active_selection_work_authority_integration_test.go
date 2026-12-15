//go:build integration

package postgres_test

import (
	"context"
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

type activeTeamSelectionWorkAuthority interface {
	RequireActiveTeamSelection(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, organizationpg.ActiveTeamSelection) error
}

// The registered participant supplies genuine original Work callbacks. This
// fixture proves the local membership fence, not session authentication or the
// parent-owned session preference effect and immutable membership-field codec.
type activeTeamSelectionWorkOwner struct {
	authority        activeTeamSelectionWorkAuthority
	expected         organizationpg.ActiveTeamSelection
	command          identity.Command
	applied, checked int
}

func (*activeTeamSelectionWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
}

func (*activeTeamSelectionWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{{Owner: "organization", OperationID: "identity.organization.team.active-set", SchemaID: "organization-active-team-selection", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
}

func (p *activeTeamSelectionWorkOwner) ValidateFeatureCommand(command identity.Command, _ kernel.CommandPlan) error {
	if command != p.command {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *activeTeamSelectionWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.authority.RequireActiveTeamSelection(ctx, w, p, command, p.expected); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied++
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 0, AfterVersion: 1}, nil
}

func (p *activeTeamSelectionWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.authority.RequireActiveTeamSelection(ctx, w, p, command, p.expected); err != nil {
		return err
	}
	p.checked++
	return nil
}

func (*activeTeamSelectionWorkOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func prepareActiveTeamSelectionWork(t *testing.T, f *orgFixture, expected organizationpg.ActiveTeamSelection) (*kernel.Coordinator, *activeTeamSelectionWorkOwner, identity.Command, kernel.CommandPlan) {
	t.Helper()
	repository := activeTeamSelectionRepository(t, f)
	guard, ok := any(repository).(activeTeamSelectionWorkAuthority)
	if !ok {
		t.Fatal("native exact current team membership Work authority is missing")
	}
	owner := &activeTeamSelectionWorkOwner{authority: guard, expected: expected}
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
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, owner})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x55}}, QueryPolicy: &kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	op := owner.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID(t), TenantID: expected.Organization.TenantID, UserID: expected.OrganizationMember.UserID, ActorID: identity.ActorID(expected.OrganizationMember.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, PolicyID: "team-selection-work", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, CorrelationID: "team-selection-work", RecordID: "synthetic-session"}
	fields := []identity.FeatureField{
		{Name: "team.selection.organization-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(expected.Organization.ID)}},
		{Name: "team.selection.team-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(expected.Team.ID)}},
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	owner.command = command
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "session", ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": "session", "aggregate.id": binding.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, "session", record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, SubjectType: "session", Lifecycle: &kernel.LifecyclePlan{EventType: "session.team_selection_changed.v1", BeforeVersion: 0, AfterVersion: 1}, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, owner, command, plan
}

func activeTeamSelectionWorkFixture(t *testing.T) (*orgFixture, organizationpg.ActiveTeamSelection) {
	t.Helper()
	f := lifecycleFixture(t)
	const tenant = "org-test-basic"
	f.create(t, tenant)
	f.add(t, tenant, "member", organization.RoleMember, 1)
	committedTeam(t, f, createTeam(t, f, tenant, "engineering", 2))
	command, err := f.service.PrepareAddTeamMember(f.ctx, teamAddRequest(t, f, tenant, 3), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, command)
	expected, err := activeTeamSelectionRepository(t, f).ReadActiveTeamSelection(f.ctx, tenant, "member", metadataOrganization, "engineering")
	if err != nil {
		t.Fatal("observe original actual local membership", err)
	}
	return f, expected
}

func TestRequireActiveTeamSelectionGenuineWorkAndNativeLifecycle(t *testing.T) {
	for _, change := range []string{"current", "native-team-rename", "native-team-member-removal", "native-team-delete"} {
		t.Run(change, func(t *testing.T) {
			f, expected := activeTeamSelectionWorkFixture(t)
			const tenant = "org-test-basic"
			coordinator, owner, nativeCommand, plan := prepareActiveTeamSelectionWork(t, f, expected)
			var transition organizationpg.PreparedCommand
			var err error
			switch change {
			case "native-team-rename":
				transition, err = f.service.PrepareUpdateTeam(f.ctx, lifecycleUpdate(t, f, tenant, 4, 2), "127.0.0.1")
			case "native-team-member-removal":
				remove := teamAddRequest(t, f, tenant, 4)
				remove.CommandID, remove.OrganizationVersion, remove.TeamVersion, remove.MembershipVersion = commandID(t), 4, 2, 1
				transition, err = f.service.PrepareRemoveTeamMember(f.ctx, remove, "127.0.0.1")
			case "native-team-delete":
				transition, err = f.service.PrepareDeleteTeam(f.ctx, lifecycleDelete(t, f, tenant, 4, 2), "127.0.0.1")
			}
			if err != nil {
				t.Fatal("prepare ordinary native lifecycle transition", err)
			}
			if change != "current" {
				committedTeam(t, f, transition)
			}
			result, err := executeDirectoryTeamNative(f.ctx, coordinator, nativeCommand, plan)
			if change == "current" {
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || owner.applied != 1 || owner.checked != 1 {
					t.Fatal("current membership did not survive both genuine original Work callbacks", err, result.Outcome, owner.applied, owner.checked)
				}
			} else if err == nil || result.Outcome == identity.CommitOutcomeCommitted || owner.applied != 0 || owner.checked != 0 {
				t.Fatal("native lifecycle drift retained original team selection authority", err, result.Outcome, owner.applied, owner.checked)
			}
		})
	}
}
