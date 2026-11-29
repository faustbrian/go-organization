//go:build integration

package postgres_test

import (
	"context"
	"encoding/base64"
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

// Native Work custody is real; this test participant is not SSO authentication
// or the live provider cascade/hold/policy owner.
type membershipGrantRetirementOwner struct {
	repository                                           *organizationpg.Repository
	scope                                                organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope
	current                                              organization.CredentialAuthorityObservation
	command                                              identity.Command
	result                                               organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementResult
	denyFinal, expireFinal, corruptSuccessor, retirePeer bool
	applyCalls                                           int
}

func (*membershipGrantRetirementOwner) Descriptor() kernel.ContributorDescriptor {
	return organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementDescriptor()
}
func (*membershipGrantRetirementOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementOperation()}
}
func (p *membershipGrantRetirementOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Lifecycle == nil || *plan.Lifecycle != p.scope.Transition() {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *membershipGrantRetirementOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	var err error
	p.result, err = p.repository.RetireSSOProviderDirectoryMembershipGrant(ctx, w, p, c, p.scope, p.current)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.corruptSuccessor {
		s := p.scope.Source
		if _, err = w.Exec(ctx, `UPDATE organization.directory_membership_grants SET active=true WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=$4::numeric AND provider_id=$5 AND connection_id=$6`, string(s.TenantID), string(s.OrganizationID), string(s.UserID), strconv.FormatUint(p.scope.MemberVersion, 10), string(s.ProviderID), string(s.ConnectionID)); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if p.retirePeer {
		s := p.scope.Survivor.Source
		if _, err = w.Exec(ctx, `UPDATE organization.directory_membership_grants SET active=false WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=$4::numeric AND provider_id=$5 AND connection_id=$6`, string(s.TenantID), string(s.OrganizationID), string(s.UserID), strconv.FormatUint(p.scope.MemberVersion, 10), string(s.ProviderID), string(s.ConnectionID)); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if p.expireFinal {
		p.current.ValidUntil = p.current.ReadStartedAt
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.scope.ExpectedVersion, AfterVersion: p.result.Version}, nil
}
func (p *membershipGrantRetirementOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.denyFinal {
		return identity.ForbiddenError{}
	}
	return p.repository.RequireSSOProviderDirectoryMembershipGrantRetirement(ctx, w, p, c, p.scope, p.current, p.result)
}
func (*membershipGrantRetirementOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func membershipGrantRetirementCommand(t *testing.T, ctx context.Context, pool *database.Pool, p *membershipGrantRetirementOwner, actor identity.UserID) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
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
	recordID, err := p.scope.RecordID()
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: commandID(t), TenantID: p.scope.Source.TenantID, UserID: actor, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "sso", PolicyVersion: 1, CorrelationID: "membership-grant-retirement", RecordID: recordID}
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
	const subject = "directory_membership_grant_retirement"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(actor)}, Subject: audit.SubjectInput{Type: subject, ID: recordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": recordID, "aggregate.before_version": strconv.FormatUint(p.scope.ExpectedVersion, 10), "aggregate.after_version": strconv.FormatUint(p.scope.ExpectedVersion+1, 10), "retention.class": "protected"}})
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

func membershipGrantRetirementSeed(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, org organization.ID, user identity.UserID) *membershipGrantRetirementOwner {
	t.Helper()
	r, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	s := organizationpg.DirectoryMembershipSource{TenantID: tenant, OrganizationID: org, UserID: user, ProviderID: "provider", ConnectionID: "connection", ResourceID: "resource"}
	peer := s
	peer.ProviderID, peer.ConnectionID, peer.ResourceID = "independent", "peer-connection", "peer-resource"
	p := &membershipGrantRetirementOwner{repository: r, scope: organizationpg.SSOProviderDeletionDirectoryMembershipGrantRetirementScope{Source: s, MemberVersion: 1, ExpectedVersion: 7, CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeGeneration: 1, SourceGeneration: 2, MappingVersion: 3, Survivor: organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{Source: peer, ExpectedVersion: 9, SourceGeneration: 2, MappingVersion: 3}}}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active) VALUES($1,$2,'independent',2,3,true),($1,$2,'disabled',2,3,false)`, string(tenant), string(org)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,$3,1,'provider','connection','resource',7,true),($1,$2,$3,1,'independent','peer-connection','peer-resource',9,true),($1,$2,$3,1,'provider','sibling','sibling-resource',7,true)`, string(tenant), string(org), string(user)); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(p.scope.CascadeID))
	if _, err := pool.Raw().Exec(ctx, projectProviderDeletion, string(tenant), string(org), "provider", "2", "3", raw); err != nil {
		t.Fatal(err)
	}
	return p
}

func membershipGrantRetirementFixture(t *testing.T) (*orgFixture, *membershipGrantRetirementOwner) {
	t.Helper()
	f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 305}, organizationpg.DirectoryMembershipMigrationSource{Version: 306}, organizationpg.DynamicRoleMigrationSource{Version: 307}, organizationpg.ProviderRoleGrantMigrationSource{Version: 308}, organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 309}, organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 310, ValidationVersion: 311})
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	return f, membershipGrantRetirementSeed(t, f.ctx, f.pool, "org-test-basic", metadataOrganization, "member")
}

func membershipGrantRetirementSnapshot(t *testing.T, ctx context.Context, pool *database.Pool, retiring ...bool) string {
	t.Helper()
	var snapshot string
	ignoreSelectedTransition := len(retiring) == 1 && retiring[0]
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'users',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,user_id) FROM identity.users x),
 'organizations',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,organization_id) FROM organization.organizations x),
 'members',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships x),
 'authority',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,policy_namespace,subject_id) FROM authorization_subject_authorities x),
 'sources',(SELECT jsonb_agg(to_jsonb(x) ORDER BY tenant_id,organization_id,provider_id) FROM organization.provider_role_sources x),
 'grants',(SELECT jsonb_agg(CASE WHEN $1 AND provider_id='provider' AND connection_id='connection' THEN to_jsonb(x)-'active'-'version' ELSE to_jsonb(x) END ORDER BY tenant_id,organization_id,user_id,member_version,provider_id,connection_id) FROM organization.directory_membership_grants x)
 )::text`, ignoreSelectedTransition).Scan(&snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestSSOProviderDeletionDirectoryMembershipGrantNativeNoMembershipChange(t *testing.T) {
	for _, scenario := range []string{"independent-provider", "obsolete-incarnation", "removed", "protected"} {
		t.Run(scenario, func(t *testing.T) {
			f, p := membershipGrantRetirementFixture(t)
			if scenario != "independent-provider" {
				p.scope.Survivor = organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{}
				change := organization.MemberRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: 3, UserID: "member", MemberVersion: 1, Role: organization.RoleAdministrator, CorrelationID: "local-incarnation"}
				var prepared organizationpg.PreparedCommand
				var err error
				if scenario == "removed" {
					change.Role = ""
					prepared, err = f.service.PrepareRemoveMember(f.ctx, change, "127.0.0.1")
				} else {
					prepared, err = f.service.PrepareUpdateMember(f.ctx, change, "127.0.0.1")
				}
				if err != nil {
					t.Fatal(err)
				}
				if result, err := f.service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("actual local membership transition", err)
				}
				if scenario != "obsolete-incarnation" {
					// A retained source at the protected/removed incarnation must
					// never be mistaken for authority to change that membership.
					if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_membership_grants SET member_version=2 WHERE provider_id='provider' AND connection_id='connection'`); err != nil {
						t.Fatal(err)
					}
					p.scope.MemberVersion = 2
				}
			}
			before := membershipGrantRetirementSnapshot(t, f.ctx, f.pool, true)
			c, command, plan := membershipGrantRetirementCommand(t, f.ctx, f.pool, p, "owner")
			result, err := executeDirectoryTeamNative(f.ctx, c, command, plan)
			if err != nil || result.Outcome != identity.CommitOutcomeCommitted || p.result.Version != 8 {
				t.Fatal("no-membership-change retirement failed", result.Outcome, err)
			}
			if after := membershipGrantRetirementSnapshot(t, f.ctx, f.pool, true); after != before {
				t.Fatal("retirement changed native membership, epochs, source or sibling rows")
			}
			var version string
			var active bool
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,active FROM organization.directory_membership_grants WHERE provider_id='provider' AND connection_id='connection'`).Scan(&version, &active); err != nil || version != "8" || active {
				t.Fatal("exact source did not reach inactive successor", version, active, err)
			}
			replay, err := executeDirectoryTeamNative(f.ctx, c, command, plan)
			if err != nil || !reflect.DeepEqual(result, replay) || p.applyCalls != 1 {
				t.Fatal("original native replay repeated source retirement", err)
			}
		})
	}
}

func TestSSOProviderDeletionDirectoryMembershipGrantRefusesSoleAndUnprovedPeers(t *testing.T) {
	f, p := membershipGrantRetirementFixture(t)
	original := p.scope
	for name, change := range map[string]func(){
		"omitted-peer":         func() { p.scope.Survivor = organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{} },
		"missing-peer":         func() { p.scope.Survivor.Source.ProviderID = "unprofiled" },
		"disabled-peer":        func() { p.scope.Survivor.Source.ProviderID = "disabled" },
		"stale-peer-grant":     func() { p.scope.Survivor.ExpectedVersion++ },
		"stale-peer-provider":  func() { p.scope.Survivor.SourceGeneration++ },
		"stale-selected-grant": func() { p.scope.ExpectedVersion++ },
		"foreign-cascade":      func() { p.scope.CascadeID = "AgICAgICAgICAgICAgICAg" },
		"future-incarnation":   func() { p.scope.MemberVersion++ },
		"final-denial":         func() { p.denyFinal = true },
		"expired-final":        func() { p.expireFinal = true },
		"lost-peer-final":      func() { p.retirePeer = true },
		"corrupt-successor":    func() { p.corruptSuccessor = true },
	} {
		t.Run(name, func(t *testing.T) {
			p.scope = original
			p.denyFinal, p.expireFinal, p.corruptSuccessor, p.retirePeer = false, false, false, false
			change()
			before := membershipGrantRetirementSnapshot(t, f.ctx, f.pool)
			c, command, plan := membershipGrantRetirementCommand(t, f.ctx, f.pool, p, "owner")
			if result, _ := executeDirectoryTeamNative(f.ctx, c, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("sole/ambiguous/stale source retirement committed")
			}
			if after := membershipGrantRetirementSnapshot(t, f.ctx, f.pool); after != before {
				t.Fatal("refused retirement changed durable rows")
			}
		})
	}
}

func TestSSOProviderDeletionDirectoryMembershipGrantSameProviderSiblingCannotPreserveSoleAuthority(t *testing.T) {
	f, p := membershipGrantRetirementFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.directory_membership_grants SET active=false WHERE provider_id='independent'`); err != nil {
		t.Fatal(err)
	}
	p.scope.Survivor = organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{}
	before := membershipGrantRetirementSnapshot(t, f.ctx, f.pool)
	c, command, plan := membershipGrantRetirementCommand(t, f.ctx, f.pool, p, "owner")
	if result, _ := executeDirectoryTeamNative(f.ctx, c, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("same-deleted-provider sibling preserved sole membership authority")
	}
	if after := membershipGrantRetirementSnapshot(t, f.ctx, f.pool); after != before {
		t.Fatal("sole-source refusal changed durable rows")
	}
}

func TestSSOProviderDeletionDirectoryMembershipGrantIncarnationCommandsHaveIndependentSubjects(t *testing.T) {
	f, first := membershipGrantRetirementFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET version=3 WHERE user_id='member'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) SELECT tenant_id,organization_id,user_id,2,provider_id,connection_id,resource_id,version,active FROM organization.directory_membership_grants WHERE provider_id='provider' AND connection_id='connection'`); err != nil {
		t.Fatal(err)
	}
	first.scope.Survivor = organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{}
	second := &membershipGrantRetirementOwner{repository: first.repository, scope: first.scope}
	second.scope.MemberVersion = 2
	firstRecord, _ := first.scope.RecordID()
	secondRecord, _ := second.scope.RecordID()
	if firstRecord == secondRecord {
		t.Fatal("incarnations share lifecycle subject")
	}
	firstCoordinator, firstCommand, firstPlan := membershipGrantRetirementCommand(t, f.ctx, f.pool, first, "owner")
	firstResult, err := executeDirectoryTeamNative(f.ctx, firstCoordinator, firstCommand, firstPlan)
	if err != nil || firstResult.Outcome != identity.CommitOutcomeCommitted || firstResult.Binding.RecordID != firstRecord {
		t.Fatal("first incarnation retirement", err)
	}
	secondCoordinator, secondCommand, secondPlan := membershipGrantRetirementCommand(t, f.ctx, f.pool, second, "owner")
	if result, err := executeDirectoryTeamNative(f.ctx, secondCoordinator, secondCommand, secondPlan); err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Binding.RecordID != secondRecord {
		t.Fatal("second incarnation collided", err)
	}
	replay, err := executeDirectoryTeamNative(f.ctx, firstCoordinator, firstCommand, firstPlan)
	if err != nil || !reflect.DeepEqual(replay, firstResult) || first.applyCalls != 1 {
		t.Fatal("sibling incarnation changed original replay", err)
	}
	for _, record := range []string{firstRecord, secondRecord} {
		var audits, events int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) JOIN audit.records r ON r.record_id=a.event_id WHERE c.purpose=$1 AND c.state='committed' AND r.subject_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) JOIN public.outbox_messages m ON m.id=o.effect_id WHERE c.purpose=$1 AND c.state='committed' AND convert_from(m.payload,'UTF8')::jsonb->>'subject_id'=$2)`, first.FeatureOperations()[0].OperationID, record).Scan(&audits, &events); err != nil || audits != 1 || events != 1 {
			t.Fatal("incarnation audit/event stream collision", audits, events, err)
		}
	}
}

func TestSSOProviderDeletionDirectoryMembershipGrantPreservesActualBearerAccess(t *testing.T) {
	f := newActiveOrganizationFixture(t)
	org := f.create(t, "membership-retirement")
	var steps []migrations.Migration
	for _, source := range []migrations.Source{organizationpg.DynamicRoleMigrationSource{Version: 7301}, organizationpg.CredentialAuthorityMigrationSource{Version: 7302}, organizationpg.DirectoryMembershipMigrationSource{Version: 7303}, organizationpg.ProviderRoleGrantMigrationSource{Version: 7304}, organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 7305}, organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 7306, ValidationVersion: 7307}} {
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
	backend, err = backend.ForNamespace("provider_membership_retirement")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(steps), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(f.ctx); err != nil {
		t.Fatal(err)
	}
	p := membershipGrantRetirementSeed(t, f.ctx, f.pool, f.owner.TenantID, org, f.memberID)
	before := f.record(t, f.member)
	read := func() {
		t.Helper()
		if _, err := f.native(t, f.pool).Get(f.ctx, organization.ReadRequest{Authentication: f.member, OrganizationID: org, CorrelationID: "same-bearer-retirement"}); err != nil {
			t.Fatal("same genuine bearer lost organization access", err)
		}
	}
	read()
	for _, badPeer := range []string{"omitted", "stale", "wrong"} {
		denied := &membershipGrantRetirementOwner{repository: p.repository, scope: p.scope}
		switch badPeer {
		case "omitted":
			denied.scope.Survivor = organizationpg.SSOProviderDeletionDirectoryMembershipGrantSurvivor{}
		case "stale":
			denied.scope.Survivor.ExpectedVersion++
		case "wrong":
			denied.scope.Survivor.Source.ProviderID = "missing"
		}
		c, command, plan := membershipGrantRetirementCommand(t, f.ctx, f.pool, denied, f.ownerID)
		unchanged := membershipGrantRetirementSnapshot(t, f.ctx, f.pool)
		if result, _ := executeDirectoryTeamNative(f.ctx, c, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("unproved peer committed")
		}
		if after := membershipGrantRetirementSnapshot(t, f.ctx, f.pool); after != unchanged {
			t.Fatal("unproved peer changed native rows")
		}
		read()
		if after := f.record(t, f.member); !reflect.DeepEqual(after, before) {
			t.Fatal("refused peer changed original session")
		}
	}
	c, command, plan := membershipGrantRetirementCommand(t, f.ctx, f.pool, p, f.ownerID)
	unchanged := membershipGrantRetirementSnapshot(t, f.ctx, f.pool, true)
	if result, err := executeDirectoryTeamNative(f.ctx, c, command, plan); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("independent-provider retirement failed", result.Outcome, err)
	}
	if after := membershipGrantRetirementSnapshot(t, f.ctx, f.pool, true); after != unchanged {
		t.Fatal("independent retirement changed native epochs or siblings")
	}
	read()
	if after := f.record(t, f.member); !reflect.DeepEqual(after, before) {
		t.Fatal("retirement changed original session authorities")
	}
}
