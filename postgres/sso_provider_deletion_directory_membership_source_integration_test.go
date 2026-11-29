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
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// Native command custody and organization authority are real. This policy
// fixture does not establish the retained SCIM connection/User policy.
type membershipSourceRetirementOwner struct {
	repository                                                 *organizationpg.Repository
	scope                                                      organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope
	current                                                    organization.CredentialAuthorityObservation
	command                                                    identity.Command
	result                                                     organizationpg.SSOProviderDeletionDirectoryMembershipSourceRetirementResult
	policyAllowed, revokePolicyFinal, denyFinal, dropPeerFinal bool
	applyCalls                                                 int
}

func (*membershipSourceRetirementOwner) Descriptor() kernel.ContributorDescriptor {
	return organizationpg.SSOProviderDeletionDirectoryMembershipSourceRetirementDescriptor()
}

func (*membershipSourceRetirementOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{organizationpg.SSOProviderDeletionDirectoryMembershipSourceRetirementOperation()}
}

func (p *membershipSourceRetirementOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Lifecycle == nil || *plan.Lifecycle != organizationpg.SSOProviderDeletionDirectoryMembershipSourceRetirementTransition(p.scope) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *membershipSourceRetirementOwner) RequireSSOProviderDeletionDirectoryMembershipRemovalPolicy(ctx context.Context, w kernel.Work, c identity.Command, scope organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope) error {
	if c != p.command || scope != p.scope || !p.policyAllowed {
		return identity.ForbiddenError{}
	}
	return w.RequireFeatureExecutionCommand(ctx, p, c)
}

func (p *membershipSourceRetirementOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	var err error
	p.result, err = p.repository.RetireSSOProviderDirectoryMembershipSource(ctx, w, p, c, p.scope, p.current)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.revokePolicyFinal {
		p.policyAllowed = false
	}
	if p.dropPeerFinal {
		d := p.scope.Source
		if _, err := w.Exec(ctx, `UPDATE organization.directory_membership_grants SET active=false,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=$4::numeric AND provider_id=$5 AND connection_id='same-provider-peer'`, string(d.TenantID), string(d.OrganizationID), string(d.UserID), strconv.FormatUint(p.scope.MemberVersion, 10), string(d.ProviderID)); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.scope.ExpectedVersion, AfterVersion: p.result.Version}, nil
}

func (p *membershipSourceRetirementOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.denyFinal {
		return identity.ForbiddenError{}
	}
	return p.repository.RequireSSOProviderDirectoryMembershipSourceRetirement(ctx, w, p, c, p.scope, p.current, p.result)
}

func (*membershipSourceRetirementOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func membershipSourceRetirementCommand(t *testing.T, ctx context.Context, pool *database.Pool, p *membershipSourceRetirementOwner, actor identity.UserID) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
	t.Helper()
	var err error
	p.current, err = p.repository.ObserveCredentialAuthority(ctx, organization.CredentialAuthorityQuery{TenantID: p.scope.Source.TenantID, OrganizationID: p.scope.Source.OrganizationID, ActorID: actor})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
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
	c, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x55}}, QueryPolicy: &kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	op := p.FeatureOperations()[0]
	b := identity.CommandBinding{CommandID: commandID(t), TenantID: p.scope.Source.TenantID, UserID: actor, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "sso", PolicyVersion: 1, CorrelationID: "membership-source-retirement", RecordID: p.scope.RecordID()}
	fields, err := p.scope.Fields()
	if err != nil {
		t.Fatal(err)
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "directory_membership_source"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(actor)}, Subject: audit.SubjectInput{Type: subject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(p.scope.ExpectedVersion, 10), "aggregate.after_version": strconv.FormatUint(p.scope.ExpectedVersion+1, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	transition := organizationpg.SSOProviderDeletionDirectoryMembershipSourceRetirementTransition(p.scope)
	plan, err := c.PrepareCommandPlan(b, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &transition, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return c, p.command, plan
}

func TestSSOProviderDeletionDirectoryMembershipSourceRetirementPreservesCurrentAccess(t *testing.T) {
	f := newActiveOrganizationFixture(t)
	selected, other := f.create(t, "source-retirement"), f.create(t, "source-unrelated")
	membershipRemovalInstall(t, f)
	// Both source rows predate permanent deletion admission. The sibling is
	// interim retained membership provenance, not independent provider authority.
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,$3,1,'provider','same-provider-peer','peer-resource',9,true)`, string(f.owner.TenantID), string(selected), string(f.memberID)); err != nil {
		t.Fatal(err)
	}
	base := membershipRemovalSeed(t, f.ctx, f.pool, f.owner.TenantID, selected, f.memberID)
	p := &membershipSourceRetirementOwner{repository: base.repository, scope: base.scope, policyAllowed: true}
	before := membershipGrantRetirementSnapshot(t, f.ctx, f.pool, true)
	sessionBefore := f.record(t, f.member)
	read := func() {
		t.Helper()
		for _, org := range []organization.ID{selected, other} {
			if _, err := f.native(t, f.pool).Get(f.ctx, organization.ReadRequest{Authentication: f.member, OrganizationID: org, CorrelationID: "same-source-retirement-bearer"}); err != nil {
				t.Fatal("original bearer lost actual membership access", err)
			}
		}
	}
	read()
	for _, mode := range []string{"policy", "final-policy", "final-owner", "lost-peer"} {
		t.Run(mode, func(t *testing.T) {
			denied := &membershipSourceRetirementOwner{repository: p.repository, scope: p.scope, policyAllowed: mode != "policy", revokePolicyFinal: mode == "final-policy", denyFinal: mode == "final-owner", dropPeerFinal: mode == "lost-peer"}
			c, command, plan := membershipSourceRetirementCommand(t, f.ctx, f.pool, denied, f.ownerID)
			allBefore := membershipGrantRetirementSnapshot(t, f.ctx, f.pool)
			if result, _ := executeDirectoryTeamNative(f.ctx, c, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("denied pre-last source withdrawal committed")
			}
			if membershipGrantRetirementSnapshot(t, f.ctx, f.pool) != allBefore {
				t.Fatal("denied withdrawal consumed source or changed member/epochs")
			}
			membershipRemovalEffects(t, f.ctx, f.pool, command, 0)
			read()
		})
	}
	c, command, plan := membershipSourceRetirementCommand(t, f.ctx, f.pool, p, f.ownerID)
	result, err := executeDirectoryTeamNative(f.ctx, c, command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || p.result.Version != 8 {
		t.Fatal("exact policy-authorized pre-last withdrawal", result.Outcome, err)
	}
	if membershipGrantRetirementSnapshot(t, f.ctx, f.pool, true) != before {
		t.Fatal("interim withdrawal changed current member, epochs or neighboring grants")
	}
	var version string
	var active bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,active FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=1 AND provider_id='provider' AND connection_id='connection'`, string(f.owner.TenantID), string(selected), string(f.memberID)).Scan(&version, &active); err != nil || version != "8" || active {
		t.Fatal("exact retained source successor", version, active, err)
	}
	read()
	if !reflect.DeepEqual(f.record(t, f.member), sessionBefore) {
		t.Fatal("pre-last retirement changed original session authority")
	}
	committed := membershipGrantRetirementSnapshot(t, f.ctx, f.pool)
	replay, err := executeDirectoryTeamNative(f.ctx, c, command, plan)
	if err != nil || !reflect.DeepEqual(result, replay) || p.applyCalls != 1 || membershipGrantRetirementSnapshot(t, f.ctx, f.pool) != committed {
		t.Fatal("original command replay repeated source withdrawal", err)
	}
	membershipRemovalEffects(t, f.ctx, f.pool, command, 1)
}

func TestSSOProviderDeletionDirectoryMembershipSourceRetirementRefusesLastSource(t *testing.T) {
	f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 305}, organizationpg.DirectoryMembershipMigrationSource{Version: 306}, organizationpg.DynamicRoleMigrationSource{Version: 307}, organizationpg.ProviderRoleGrantMigrationSource{Version: 308}, organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 309}, organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 310, ValidationVersion: 311})
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	base := membershipRemovalSeed(t, f.ctx, f.pool, "org-test-basic", metadataOrganization, "member")
	p := &membershipSourceRetirementOwner{repository: base.repository, scope: base.scope, policyAllowed: true}
	c, command, plan := membershipSourceRetirementCommand(t, f.ctx, f.pool, p, "owner")
	before := membershipGrantRetirementSnapshot(t, f.ctx, f.pool)
	if result, _ := executeDirectoryTeamNative(f.ctx, c, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("interim operation consumed the last current source")
	}
	if membershipGrantRetirementSnapshot(t, f.ctx, f.pool) != before {
		t.Fatal("last-source refusal changed source, current member or authority")
	}
	membershipRemovalEffects(t, f.ctx, f.pool, command, 0)
}
