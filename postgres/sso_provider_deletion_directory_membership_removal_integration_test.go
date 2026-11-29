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
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// Only native Work and organization authority are under test. The explicit
// policy fixture below is not the SCIM connection/resource policy owner and
// cannot establish that a live provider cascade is eligible for removal.
type membershipRemovalOwner struct {
	repository                                  *organizationpg.Repository
	scope                                       organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope
	current                                     organization.CredentialAuthorityObservation
	command                                     identity.Command
	result                                      organizationpg.SSOProviderDeletionDirectoryMembershipRemovalResult
	policyAllowed, revokePolicyFinal, denyFinal bool
	applyCalls                                  int
}

func (*membershipRemovalOwner) Descriptor() kernel.ContributorDescriptor {
	return organizationpg.SSOProviderDeletionDirectoryMembershipRemovalDescriptor()
}

func (*membershipRemovalOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{organizationpg.SSOProviderDeletionDirectoryMembershipRemovalOperation()}
}

func (p *membershipRemovalOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Lifecycle == nil || *plan.Lifecycle != p.scope.Transition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *membershipRemovalOwner) RequireSSOProviderDeletionDirectoryMembershipRemovalPolicy(ctx context.Context, w kernel.Work, c identity.Command, s organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope) error {
	if c != p.command || s != p.scope || !p.policyAllowed {
		return identity.ForbiddenError{}
	}
	return w.RequireFeatureExecutionCommand(ctx, p, c)
}

func (p *membershipRemovalOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	var err error
	p.result, err = p.repository.RemoveSSOProviderDirectoryMembership(ctx, w, p, c, p.scope, p.current)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.revokePolicyFinal {
		p.policyAllowed = false
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.scope.ExpectedVersion, AfterVersion: p.result.Version}, nil
}

func (p *membershipRemovalOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.denyFinal {
		return identity.ForbiddenError{}
	}
	return p.repository.RequireSSOProviderDirectoryMembershipRemoval(ctx, w, p, c, p.scope, p.current, p.result)
}

func (*membershipRemovalOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func membershipRemovalCommand(t *testing.T, ctx context.Context, pool *database.Pool, p *membershipRemovalOwner, actor identity.UserID) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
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
	coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x55}}, QueryPolicy: &kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	op := p.FeatureOperations()[0]
	recordID := p.scope.RecordID()
	if recordID == "" {
		t.Fatal("invalid removal record scope")
	}
	b := identity.CommandBinding{CommandID: commandID(t), TenantID: p.scope.Source.TenantID, UserID: actor, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "sso", PolicyVersion: 1, CorrelationID: "membership-removal", RecordID: recordID}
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
	const subject = "directory_membership_removal"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(actor)}, Subject: audit.SubjectInput{Type: subject, ID: recordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": recordID, "aggregate.before_version": strconv.FormatUint(p.scope.ExpectedVersion, 10), "aggregate.after_version": strconv.FormatUint(p.scope.ExpectedVersion+1, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := p.scope.Transition()
	plan, err := coordinator.PrepareCommandPlan(b, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, p.command, plan
}

func membershipRemovalSeed(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, org organization.ID, user identity.UserID) *membershipRemovalOwner {
	t.Helper()
	repository, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	p := &membershipRemovalOwner{repository: repository, policyAllowed: true, scope: organizationpg.SSOProviderDeletionDirectoryMembershipRemovalScope{Source: organizationpg.DirectoryMembershipSource{TenantID: tenant, OrganizationID: org, UserID: user, ProviderID: "provider", ConnectionID: "connection", ResourceID: "resource"}, MemberVersion: 1, ExpectedVersion: 7, ConnectionVersion: 4, ResourceVersion: 5, CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeGeneration: 1, SourceGeneration: 2, MappingVersion: 3}}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,$3,1,'provider','connection','resource',7,true)`, string(tenant), string(org), string(user)); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(p.scope.CascadeID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, projectProviderDeletion, string(tenant), string(org), "provider", "2", "3", raw); err != nil {
		t.Fatal(err)
	}
	return p
}

func membershipRemovalInstall(t *testing.T, f *activeOrganizationFixture) {
	t.Helper()
	var steps []migrations.Migration
	for _, source := range []migrations.Source{organizationpg.DynamicRoleMigrationSource{Version: 7401}, organizationpg.CredentialAuthorityMigrationSource{Version: 7402}, organizationpg.DirectoryMembershipMigrationSource{Version: 7403}, organizationpg.ProviderRoleGrantMigrationSource{Version: 7404}, organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 7405}, organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 7406, ValidationVersion: 7407}} {
		next, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, next...)
	}
	backend, err := migrationpg.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("provider_membership_removal")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(steps), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal(err)
	}
}

func membershipRemovalConservedState(t *testing.T, f *activeOrganizationFixture, p *membershipRemovalOwner) string {
	t.Helper()
	s := p.scope.Source
	authority, err := organizationpg.OrganizationAuthorityScope(s.TenantID, s.OrganizationID, s.UserID)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,user_id) FROM identity.users x),
 'credentials',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,user_id) FROM identity_password.credentials x),
 'sessions',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,session_id) FROM session_store.sessions x),
 'families',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,family_id) FROM session_store.families x),
 'organizations',(SELECT jsonb_agg(CASE WHEN tenant_id=$1 AND organization_id=$2 THEN to_jsonb(x)-'version'-'member_count' ELSE to_jsonb(x) END ORDER BY tenant_id,organization_id) FROM organization.organizations x),
 'members',(SELECT jsonb_agg(CASE WHEN tenant_id=$1 AND organization_id=$2 AND user_id=$3 THEN to_jsonb(x)-'state'-'version'-'authorization_version' ELSE to_jsonb(x) END ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships x),
 'authorities',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities x WHERE NOT (tenant_id=$1 AND policy_namespace=$4 AND subject_id=$3)),
 'sources',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources x),
 'grants',(SELECT jsonb_agg(CASE WHEN tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=1 AND provider_id='provider' AND connection_id='connection' THEN to_jsonb(x)-'version'-'active' ELSE to_jsonb(x) END ORDER BY tenant_id,organization_id,user_id,member_version,provider_id,connection_id) FROM organization.directory_membership_grants x)
 )::text`, string(s.TenantID), string(s.OrganizationID), string(s.UserID), authority.PolicyNamespace).Scan(&snapshot); err != nil {
		t.Fatal("snapshot non-target and native identity authority", err)
	}
	return snapshot
}

func membershipRemovalEffects(t *testing.T, ctx context.Context, pool *database.Pool, command identity.Command, want int) {
	t.Helper()
	feature, ok := command.Feature()
	if !ok {
		t.Fatal("missing removal feature command")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(feature.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var succeeded, rejected, events int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id
   WHERE a.command_id=$1 AND a.tenant_id=$2 AND r.subject_id=$3 AND r.outcome=$4),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN audit.records r ON r.record_id=a.event_id
   WHERE a.command_id=$1 AND a.tenant_id=$2 AND r.subject_id=$3 AND r.outcome<>$4),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN public.outbox_messages m ON m.id=o.effect_id
	   WHERE o.command_id=$1 AND o.tenant_id=$2)`, raw, string(feature.Binding.TenantID), feature.Binding.RecordID, int16(audit.OutcomeSucceeded)).
		Scan(&succeeded, &rejected, &events); err != nil || succeeded != want || rejected != 1-want || events != want {
		t.Fatal("removal audit/outbox atomicity", succeeded, rejected, events, err)
	}
}

func TestSSOProviderDeletionDirectoryMembershipRemovalChangesOnlySelectedOrganizationAccess(t *testing.T) {
	f := newActiveOrganizationFixture(t)
	selected, other := f.create(t, "membership-removal"), f.create(t, "membership-conserved")
	membershipRemovalInstall(t, f)
	p := membershipRemovalSeed(t, f.ctx, f.pool, f.owner.TenantID, selected, f.memberID)
	service := f.native(t, f.pool)
	read := func(org organization.ID, wantAllowed bool) {
		t.Helper()
		_, err := service.Get(f.ctx, organization.ReadRequest{Authentication: f.member, OrganizationID: org, CorrelationID: "original-removal-bearer"})
		if wantAllowed && err != nil || !wantAllowed && !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("same genuine bearer organization permission", wantAllowed, err)
		}
	}
	read(selected, true)
	read(other, true)
	originalSession := f.record(t, f.member)
	originalMembership, err := p.repository.ObserveDirectoryMembership(f.ctx, p.scope.Source)
	if err != nil || !originalMembership.Member.Active || originalMembership.Member.Role != organization.RoleMember || !originalMembership.ContributionActive {
		t.Fatal("sole current source fixture", err)
	}
	for _, scenario := range []string{"policy-denial", "final-policy-denial", "final-participant-denial"} {
		t.Run(scenario, func(t *testing.T) {
			denied := &membershipRemovalOwner{repository: p.repository, scope: p.scope, policyAllowed: scenario != "policy-denial", revokePolicyFinal: scenario == "final-policy-denial", denyFinal: scenario == "final-participant-denial"}
			coordinator, command, plan := membershipRemovalCommand(t, f.ctx, f.pool, denied, f.ownerID)
			before := membershipGrantRetirementSnapshot(t, f.ctx, f.pool)
			nativeBefore := membershipRemovalConservedState(t, f, p)
			if result, _ := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("denied removal committed")
			}
			if membershipGrantRetirementSnapshot(t, f.ctx, f.pool) != before || membershipRemovalConservedState(t, f, p) != nativeBefore {
				t.Fatal("denied removal changed durable organization or native identity authority")
			}
			membershipRemovalEffects(t, f.ctx, f.pool, command, 0)
			read(selected, true)
			read(other, true)
		})
	}
	coordinator, command, plan := membershipRemovalCommand(t, f.ctx, f.pool, p, f.ownerID)
	conserved := membershipRemovalConservedState(t, f, p)
	result, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || p.result.Version != 8 || p.result.OrganizationVersion != p.current.Version+1 {
		t.Fatal("sole-source native removal", result.Outcome, err)
	}
	after, err := p.repository.ObserveDirectoryMembership(f.ctx, p.scope.Source)
	if err != nil || after.ContributionActive || after.ContributionVersion != 0 || after.Member.Active || after.Member.Version != originalMembership.Member.Version+1 || after.Member.AuthorizationVersion != originalMembership.Member.AuthorizationVersion+1 {
		t.Fatal("exact source, member and scoped authority successors", err)
	}
	authority, err := organizationpg.OrganizationAuthorityScope(p.scope.Source.TenantID, selected, f.memberID)
	if err != nil {
		t.Fatal(err)
	}
	var grantVersion, scopedVersion string
	var grantActive bool
	var members, owners int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT g.version::text,g.active,a.version::text,o.member_count,o.owner_count
 FROM organization.directory_membership_grants g
 JOIN organization.organizations o USING(tenant_id,organization_id)
 JOIN authorization_subject_authorities a ON a.tenant_id=g.tenant_id AND a.subject_id=g.user_id AND a.policy_namespace=$4
 WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.user_id=$3 AND g.member_version=1 AND g.provider_id='provider' AND g.connection_id='connection'`, string(p.scope.Source.TenantID), string(selected), string(f.memberID), authority.PolicyNamespace).Scan(&grantVersion, &grantActive, &scopedVersion, &members, &owners); err != nil || grantVersion != "8" || grantActive || scopedVersion != strconv.FormatUint(after.Member.AuthorizationVersion, 10) || members != 1 || owners != 1 {
		t.Fatal("retained grant, scoped authority or organization counts", err)
	}
	ownerAfter, err := p.repository.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: p.scope.Source.TenantID, OrganizationID: selected, ActorID: f.ownerID})
	if err != nil || ownerAfter.Version != p.result.OrganizationVersion || ownerAfter.CredentialVersion != p.current.CredentialVersion {
		t.Fatal("organization authority did not advance independently of credential authority", err)
	}
	if membershipRemovalConservedState(t, f, p) != conserved {
		t.Fatal("removal changed non-target or native identity state")
	}
	read(selected, false)
	read(other, true)
	if !reflect.DeepEqual(f.record(t, f.member), originalSession) {
		t.Fatal("membership removal changed original session or family authority")
	}
	committed := membershipGrantRetirementSnapshot(t, f.ctx, f.pool)
	replay, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
	if err != nil || !reflect.DeepEqual(result, replay) || p.applyCalls != 1 || membershipGrantRetirementSnapshot(t, f.ctx, f.pool) != committed {
		t.Fatal("original removal replay repeated or changed the committed result", err)
	}
	membershipRemovalEffects(t, f.ctx, f.pool, command, 1)
	read(selected, false)
	read(other, true)
}

func TestSSOProviderDeletionDirectoryMembershipRemovalRefusesOtherSourcesAndProtectedIncarnations(t *testing.T) {
	for _, scenario := range []string{"independent-source", "same-provider-source", "protected-member", "replaced-incarnation"} {
		t.Run(scenario, func(t *testing.T) {
			f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 305}, organizationpg.DirectoryMembershipMigrationSource{Version: 306}, organizationpg.DynamicRoleMigrationSource{Version: 307}, organizationpg.ProviderRoleGrantMigrationSource{Version: 308}, organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 309}, organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 310, ValidationVersion: 311})
			f.create(t, "org-test-basic")
			f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
			p := membershipRemovalSeed(t, f.ctx, f.pool, "org-test-basic", metadataOrganization, "member")
			if scenario == "independent-source" || scenario == "same-provider-source" {
				provider := "provider"
				if scenario == "independent-source" {
					provider = "independent"
					if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active) VALUES('org-test-basic',$1,'independent',2,3,true)`, string(metadataOrganization)); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES('org-test-basic',$1,'member',1,$2,'peer-connection','peer-resource',9,true)`, string(metadataOrganization), provider); err != nil {
					t.Fatal(err)
				}
			} else {
				change, err := f.service.PrepareUpdateMember(f.ctx, organization.MemberRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: 3, UserID: "member", MemberVersion: 1, Role: organization.RoleAdministrator, CorrelationID: "protect-current-member"}, "127.0.0.1")
				if err != nil {
					t.Fatal(err)
				}
				if result, err := f.service.Execute(f.ctx, change); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("actual local replacement/protection", err)
				}
				if scenario == "protected-member" {
					if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_membership_grants SET member_version=2 WHERE tenant_id='org-test-basic' AND organization_id=$1 AND user_id='member'`, string(metadataOrganization)); err != nil {
						t.Fatal(err)
					}
					p.scope.MemberVersion = 2
				} else {
					current, err := p.repository.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: "org-test-basic", OrganizationID: metadataOrganization, ActorID: "owner"})
					if err != nil {
						t.Fatal(err)
					}
					replacement, err := f.service.PrepareUpdateMember(f.ctx, organization.MemberRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: current.Version, UserID: "member", MemberVersion: 2, Role: organization.RoleMember, CorrelationID: "replace-with-local-member"}, "127.0.0.1")
					if err != nil {
						t.Fatal(err)
					}
					if result, err := f.service.Execute(f.ctx, replacement); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
						t.Fatal("actual ordinary local replacement", err)
					}
				}
			}
			coordinator, command, plan := membershipRemovalCommand(t, f.ctx, f.pool, p, "owner")
			before := membershipGrantRetirementSnapshot(t, f.ctx, f.pool)
			if result, _ := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("non-sole or protected/replaced membership removal committed")
			}
			if membershipGrantRetirementSnapshot(t, f.ctx, f.pool) != before {
				t.Fatal("refused removal changed native membership, source or authority rows")
			}
			membershipRemovalEffects(t, f.ctx, f.pool, command, 0)
		})
	}
}
