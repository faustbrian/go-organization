//go:build integration

package postgres_test

import (
	"context"
	"encoding/base64"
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

// This native participant proves borrowed Work custody, not the SSO owner's
// authentication, live cascade generation, holds or deletion-policy admission.
type directoryTeamRetirementWorkOwner struct {
	repository                                   *organizationpg.Repository
	scope                                        organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope
	current                                      organization.CredentialAuthorityObservation
	command                                      identity.Command
	result                                       organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementResult
	denyFinal, corruptSuccessor, expireAuthority bool
	applyCalls                                   int
}

func (*directoryTeamRetirementWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementDescriptor()
}
func (*directoryTeamRetirementWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementOperation()}
}
func (p *directoryTeamRetirementWorkOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Lifecycle == nil || *plan.Lifecycle != p.scope.Transition() {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *directoryTeamRetirementWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	var err error
	p.result, err = p.repository.RetireSSOProviderDirectoryTeamGrant(ctx, w, p, c, p.scope, p.current)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.corruptSuccessor {
		if _, err := w.Exec(ctx, `UPDATE organization.directory_team_grants SET active=true WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7`, directoryTeamRetirementArgs(p.scope.Scope)...); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if p.expireAuthority {
		p.current.ValidUntil = p.current.ReadStartedAt
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.scope.ExpectedVersion, AfterVersion: p.result.Version}, nil
}
func (p *directoryTeamRetirementWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.denyFinal {
		return identity.ForbiddenError{}
	}
	return p.repository.RequireSSOProviderDirectoryTeamGrantRetirement(ctx, w, p, c, p.scope, p.current)
}
func (*directoryTeamRetirementWorkOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func directoryTeamRetirementArgs(s organizationpg.DirectoryTeamGrantScope) []any {
	return []any{string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID), string(s.GroupID), string(s.TeamID), string(s.UserID)}
}

func directoryTeamRetirementFixture(t *testing.T) (*orgFixture, *directoryTeamRetirementWorkOwner) {
	t.Helper()
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304},
		organizationpg.DynamicRoleMigrationSource{Version: 305}, organizationpg.TeamRoleBindingMigrationSource{Version: 306},
		organizationpg.CredentialAuthorityMigrationSource{Version: 307}, organizationpg.DirectoryTeamGrantMigrationSource{Version: 308},
		organizationpg.DirectoryTeamRoleMigrationSource{Version: 309}, organizationpg.ProviderRoleGrantMigrationSource{Version: 310},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 311},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 312, ValidationVersion: 313})
	f.teams = organization.TeamConfig{Version: 1, MaximumTeams: 10, MaximumMembers: 10, LifecycleVersion: 1}
	f.dynamicRoles = customRoleConfig()
	f.dynamicRoles.TeamBindingsVersion = 1
	f.compose(t)
	const tenant = "org-test-basic"
	f.create(t, tenant)
	f.add(t, tenant, "member", organization.RoleMember, 1)
	committedTeam(t, f, createTeam(t, f, tenant, "engineering", 2))
	commitRole(t, f, prepareRole(t, f, 3), nil)
	q := organization.DynamicRoleReadRequest{Authentication: f.auth(tenant, "owner"), OrganizationID: metadataOrganization, RoleID: "reader", TargetTeamID: "engineering", CorrelationID: "retirement-role"}
	view := teamRoleSnapshot(t, f, q)
	prepared, err := f.service.PrepareAssignTeamDynamicRole(f.ctx, teamRoleRequest(t, q, view), "127.0.0.1")
	commitRole(t, f, prepared, err)
	r, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	p := &directoryTeamRetirementWorkOwner{repository: r, scope: organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementScope{
		Scope:     organizationpg.DirectoryTeamGrantScope{TenantID: tenant, OrganizationID: metadataOrganization, ProviderID: "provider", ConnectionID: "connection", GroupID: "group-a", TeamID: "engineering", UserID: "member"},
		CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeGeneration: 1, SourceGeneration: 2, MappingVersion: 3, ExpectedVersion: 1,
	}}
	for _, statement := range []string{
		`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) VALUES($1,$2,'engineering','owner','active',1,1)`,
		`INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state) VALUES($1,$2,'reader','owner',1,1,'active')`,
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active) VALUES($1,$2,'other-provider',2,3,true),($1,$2,'disabled-provider',2,3,false)`,
		`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active) VALUES($1,$2,'provider','connection','group-a','engineering','member',1,1,true),($1,$2,'other-provider','connection','group-a','engineering','member',1,1,true),($1,$2,'provider','other-connection','group-a','engineering','member',1,1,true),($1,$2,'provider','connection','other-group','engineering','member',1,1,true)`,
		`INSERT INTO organization.directory_team_role_grants(tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version) VALUES($1,$2,'member','provider','connection','group-a','engineering','source-member','reader',1,1,1,3,1)`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, tenant, string(metadataOrganization)); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(p.scope.CascadeID))
	if _, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, tenant, string(metadataOrganization), "provider", "2", "3", raw); err != nil {
		t.Fatal(err)
	}
	return f, p
}

func directoryTeamRetirementNativeCommand(t *testing.T, f *orgFixture, p *directoryTeamRetirementWorkOwner) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
	t.Helper()
	var err error
	p.current, err = p.repository.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: p.scope.Scope.TenantID, OrganizationID: p.scope.Scope.OrganizationID, ActorID: "owner"})
	if err != nil {
		t.Fatal(err)
	}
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
	c, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x55}}, QueryPolicy: &kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	op := p.FeatureOperations()[0]
	recordID, err := p.scope.Scope.RecordID()
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: commandID(t), TenantID: p.scope.Scope.TenantID, UserID: "owner", ActorID: "owner", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, PolicyID: "sso", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "directory-team-retirement", RecordID: recordID}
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
	const subject = "directory_team_grant_retirement"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "owner"}, Subject: audit.SubjectInput{Type: subject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(p.scope.ExpectedVersion, 10), "aggregate.after_version": strconv.FormatUint(p.scope.ExpectedVersion+1, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := p.scope.Transition()
	plan, err := c.PrepareCommandPlan(b, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return c, p.command, plan
}

func directoryTeamRetirementSnapshot(t *testing.T, f *orgFixture) string {
	t.Helper()
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'organizations',(SELECT jsonb_agg(to_jsonb(x)) FROM organization.organizations x),
 'memberships',(SELECT jsonb_agg(to_jsonb(x) ORDER BY user_id) FROM organization.memberships x),
 'teams',(SELECT jsonb_agg(to_jsonb(x) ORDER BY team_id) FROM organization.teams x),
 'local_team_members',(SELECT jsonb_agg(to_jsonb(x) ORDER BY team_id,user_id) FROM organization.team_memberships x),
 'role_grants',(SELECT jsonb_agg(to_jsonb(x) ORDER BY provider_id,connection_id,group_id) FROM organization.directory_team_role_grants x),
 'direct_roles',(SELECT jsonb_agg(to_jsonb(x) ORDER BY user_id,role_id) FROM organization.role_bindings x),
 'bindings',(SELECT jsonb_agg(to_jsonb(x) ORDER BY team_id,role_id) FROM organization.team_role_bindings x),
 'siblings',(SELECT jsonb_agg(to_jsonb(x) ORDER BY provider_id,connection_id,group_id) FROM organization.directory_team_grants x WHERE provider_id<>'provider' OR connection_id<>'connection' OR group_id<>'group-a'),
 'source',(SELECT jsonb_agg(to_jsonb(x)) FROM organization.provider_role_sources x)
 )::text`).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestSSOProviderDeletionDirectoryTeamGrantNativeRetirementPreservesHistoryAndReplay(t *testing.T) {
	f, p := directoryTeamRetirementFixture(t)
	before := directoryTeamRetirementSnapshot(t, f)
	authorityCalls := 0
	reader, err := p.repository.WithDirectoryTeamRoles(func(_ context.Context, sources []organizationpg.DirectoryTeamRoleSource) ([]bool, error) {
		authorityCalls++
		if len(sources) != 1 || sources[0].Scope != p.scope.Scope {
			t.Fatal("wrong actual role candidate")
		}
		return []bool{true}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	read := func(want int) {
		t.Helper()
		view, err := reader.Read(f.ctx, organization.Query{Operation: organization.CheckPermission, TenantID: p.scope.Scope.TenantID, OrganizationID: p.scope.Scope.OrganizationID, ActorID: "member", Limit: 10, IncludeTeamRoles: true})
		if err != nil || len(view.DynamicRoles) != want {
			t.Fatal("actual role candidate eligibility", len(view.DynamicRoles), err)
		}
	}
	read(1)
	if authorityCalls != 1 {
		t.Fatal("negative control never consulted source")
	}
	c, command, plan := directoryTeamRetirementNativeCommand(t, f, p)
	result, err := executeDirectoryTeamNative(f.ctx, c, command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || p.result.Version != 2 {
		t.Fatal("exact active grant did not retire", result.Outcome, err)
	}
	read(0)
	if authorityCalls != 1 {
		t.Fatal("retired linked role remained a candidate")
	}
	var version string
	var active bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,active FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7`, directoryTeamRetirementArgs(p.scope.Scope)...).Scan(&version, &active); err != nil || version != "2" || active {
		t.Fatal("wrong retained successor", version, active, err)
	}
	if after := directoryTeamRetirementSnapshot(t, f); after != before {
		t.Fatal("retirement changed historical roles, source or neighboring/local state")
	}
	result, err = executeDirectoryTeamNative(f.ctx, c, command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || p.applyCalls != 1 {
		t.Fatal("native replay repeated mutation", result.Outcome, p.applyCalls, err)
	}
	p.scope.ExpectedVersion = 2
	c, command, plan = directoryTeamRetirementNativeCommand(t, f, p)
	if result, _ := executeDirectoryTeamNative(f.ctx, c, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("new command treated an inactive successor as an active source")
	}
}

func TestSSOProviderDeletionDirectoryTeamGrantDeniesStaleSourcesAndRollsBack(t *testing.T) {
	f, p := directoryTeamRetirementFixture(t)
	original := p.scope
	before := directoryTeamRetirementSnapshot(t, f)
	for name, change := range map[string]func(){
		"stale-version":            func() { p.scope.ExpectedVersion++ },
		"foreign-cascade":          func() { p.scope.CascadeID = "AgICAgICAgICAgICAgICAg" },
		"stale-source-generation":  func() { p.scope.SourceGeneration++ },
		"stale-mapping":            func() { p.scope.MappingVersion++ },
		"sibling-provider":         func() { p.scope.Scope.ProviderID = "other-provider" },
		"ordinary-disabled-source": func() { p.scope.Scope.ProviderID = "disabled-provider" },
		"missing-group":            func() { p.scope.Scope.GroupID = "missing" },
		"final-denial":             func() { p.denyFinal = true },
		"corrupt-successor":        func() { p.corruptSuccessor = true },
		"expired-authority":        func() { p.expireAuthority = true },
	} {
		t.Run(name, func(t *testing.T) {
			p.scope = original
			p.denyFinal, p.corruptSuccessor, p.expireAuthority = false, false, false
			change()
			c, command, plan := directoryTeamRetirementNativeCommand(t, f, p)
			result, _ := executeDirectoryTeamNative(f.ctx, c, command, plan)
			if result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("denied retirement committed")
			}
			var version string
			var active bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,active FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7`, directoryTeamRetirementArgs(original.Scope)...).Scan(&version, &active); err != nil || version != "1" || !active {
				t.Fatal("failed operation left provisional retirement", version, active, err)
			}
			if after := directoryTeamRetirementSnapshot(t, f); after != before {
				t.Fatal("denied operation changed preserved state")
			}
		})
	}
}

func TestSSOProviderDeletionDirectoryTeamGrantSiblingCommandsHaveIndependentLifecycleSubjects(t *testing.T) {
	f, first := directoryTeamRetirementFixture(t)
	second := &directoryTeamRetirementWorkOwner{repository: first.repository, scope: first.scope}
	second.scope.Scope.ConnectionID = "other-connection"
	firstRecord, err := first.scope.Scope.RecordID()
	if err != nil {
		t.Fatal(err)
	}
	secondRecord, err := second.scope.Scope.RecordID()
	if err != nil || firstRecord == secondRecord || first.scope.CascadeID != second.scope.CascadeID {
		t.Fatal("fixture must have two exact grants in one cascade", err)
	}
	firstCoordinator, firstCommand, firstPlan := directoryTeamRetirementNativeCommand(t, f, first)
	firstResult, err := executeDirectoryTeamNative(f.ctx, firstCoordinator, firstCommand, firstPlan)
	if err != nil || firstResult.Outcome != identity.CommitOutcomeCommitted || firstResult.Binding.RecordID != firstRecord ||
		firstResult.Feature == nil || firstResult.Feature.BeforeVersion != 1 || firstResult.Feature.AfterVersion != 2 {
		t.Fatal("first contribution did not retire under its own native subject", firstResult.Outcome, err)
	}
	secondCoordinator, secondCommand, secondPlan := directoryTeamRetirementNativeCommand(t, f, second)
	secondResult, err := executeDirectoryTeamNative(f.ctx, secondCoordinator, secondCommand, secondPlan)
	if err != nil || secondResult.Outcome != identity.CommitOutcomeCommitted || secondResult.Binding.RecordID != secondRecord ||
		secondResult.Feature == nil || secondResult.Feature.BeforeVersion != 1 || secondResult.Feature.AfterVersion != 2 {
		t.Fatal("sibling contribution collided with the first version stream", secondResult.Outcome, err)
	}
	first.result = organizationpg.SSOProviderDeletionDirectoryTeamGrantRetirementResult{}
	replay, err := executeDirectoryTeamNative(f.ctx, firstCoordinator, firstCommand, firstPlan)
	if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Binding.RecordID != firstRecord ||
		replay.Feature == nil || *replay.Feature != *firstResult.Feature || first.applyCalls != 1 || second.applyCalls != 1 {
		t.Fatal("same-target original replay changed after sibling retirement", replay.Outcome, err)
	}
	for _, record := range []string{firstRecord, secondRecord} {
		var commands, audits, events int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose=$1 AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id)
 JOIN audit.records r ON r.record_id=a.event_id
 WHERE c.purpose=$1 AND c.state='committed' AND r.subject_id=$2
 AND convert_from(r.canonical_record,'UTF8')::jsonb->'attributes'->>'aggregate.before_version'='1'
 AND convert_from(r.canonical_record,'UTF8')::jsonb->'attributes'->>'aggregate.after_version'='2'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id)
 JOIN public.outbox_messages m ON m.id=o.effect_id
 WHERE c.purpose=$1 AND c.state='committed'
 AND convert_from(m.payload,'UTF8')::jsonb->>'subject_id'=$2
 AND convert_from(m.payload,'UTF8')::jsonb->>'before_version'='1'
 AND convert_from(m.payload,'UTF8')::jsonb->>'after_version'='2')`, first.FeatureOperations()[0].OperationID, record).Scan(&commands, &audits, &events); err != nil || commands != 2 || audits != 1 || events != 1 {
			t.Fatal("sibling retirement or replay lost exact native audit/event subject", commands, audits, events, err)
		}
	}
}
