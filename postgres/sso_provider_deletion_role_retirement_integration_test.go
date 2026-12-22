//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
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

// This native contributor proves the adapter's borrowed-Work boundary, not
// authentication or the real SSO provider/cascade/policy admission.
type roleRetirementWorkOwner struct {
	repository *organizationpg.Repository
	scope      organizationpg.SSOProviderDeletionRoleRetirementScope
	current    organization.CredentialAuthorityObservation
	command    identity.Command
	result     organizationpg.SSOProviderDeletionRoleRetirementResult
	denyFinal  bool
	applyCalls int
	applyErr   error
	finalErr   error
}

func (*roleRetirementWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return organizationpg.SSOProviderDeletionRoleRetirementDescriptor()
}

func (*roleRetirementWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{organizationpg.SSOProviderDeletionRoleRetirementOperation()}
}

func (p *roleRetirementWorkOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Lifecycle == nil || *plan.Lifecycle != p.scope.Transition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *roleRetirementWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	var err error
	p.result, err = p.repository.RetireSSOProviderRoleLinks(ctx, w, p, c, p.scope, p.current)
	p.applyErr = err
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.scope.ExpectedRevision, AfterVersion: p.result.Revision}, nil
}

func (p *roleRetirementWorkOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.denyFinal || c != p.command {
		p.finalErr = identity.ForbiddenError{}
		return p.finalErr
	}
	p.finalErr = p.repository.RequireCredentialAuthority(ctx, w, p, p.current)
	return p.finalErr
}

func (*roleRetirementWorkOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func roleRetirementNativeCommand(t *testing.T, f *orgFixture, p *roleRetirementWorkOwner) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
	t.Helper()
	var err error
	p.current, err = p.repository.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: p.scope.TenantID, OrganizationID: p.scope.OrganizationID, ActorID: "owner"})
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
	coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x55}}, QueryPolicy: &kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	op := p.FeatureOperations()[0]
	binding := identity.CommandBinding{CommandID: commandID(t), TenantID: p.scope.TenantID, UserID: "owner", ActorID: "owner", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, PolicyID: "sso", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "provider-role-retirement", RecordID: string(p.scope.CascadeID)}
	fields, err := p.scope.Fields()
	if err != nil {
		t.Fatal(err)
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	const subject = "provider_role_retirement"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "owner"}, Subject: audit.SubjectInput{Type: subject, ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": subject, "aggregate.id": binding.RecordID, "aggregate.before_version": strconv.FormatUint(p.scope.ExpectedRevision, 10), "aggregate.after_version": strconv.FormatUint(p.scope.ExpectedRevision+1, 10), "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := p.scope.Transition()
	plan, err := coordinator.PrepareCommandPlan(binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, p.command, plan
}

func roleRetirementFixture(t *testing.T) (*orgFixture, *roleRetirementWorkOwner) {
	t.Helper()
	f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 304},
		organizationpg.DynamicRoleMigrationSource{Version: 305}, organizationpg.ProviderRoleGrantMigrationSource{Version: 306},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 307},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 308, ValidationVersion: 309},
		organizationpg.SSOProviderDeletionRoleRetirementMigrationSource{Version: 310, ValidationVersion: 311, IndexVersion: 312},
		organizationpg.DomainClaimMigrationSource{Version: 313})
	f.dynamicRoles = customRoleConfig()
	f.compose(t)
	f.create(t, "org-test-basic")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	commitRole(t, f, prepareRole(t, f, 2), nil)
	prepared, err := f.service.PrepareAssignDynamicRole(f.ctx, roleBindingRequest(t, f, 3), "127.0.0.1")
	commitRole(t, f, prepared, err)
	seedProviderRoleGrant(t, f, "provider", []string{"reader"})
	seedProviderRoleGrant(t, f, "other-provider", []string{"reader"})
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.domain_claims(tenant_id,organization_id,claim_id,canonical_domain,state,version) VALUES('org-test-basic',$1,'independent-claim','retirement.example.test','requested',1)`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	// Membership and grant rows intentionally retain existing incarnation/version
	// fields; no lifecycle operation is used to rewrite or retire these members.
	for _, statement := range []string{
		`INSERT INTO identity.users(tenant_id,user_id,status,version) SELECT 'org-test-basic','retire-'||lpad(i::text,3,'0'),'active',1 FROM generate_series(1,64) i`,
		`INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) SELECT tenant_id,$1,user_id,'member','active',1,1 FROM identity.users WHERE tenant_id='org-test-basic' AND user_id LIKE 'retire-%'`,
		`INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids) SELECT tenant_id,organization_id,user_id,'provider',1,2,1,now(),now(),CASE WHEN user_id='retire-064' THEN ARRAY['reader'] ELSE '{}'::text[] END FROM organization.memberships WHERE tenant_id='org-test-basic' AND organization_id=$1 AND user_id LIKE 'retire-%'`,
	} {
		var args []any
		if strings.Contains(statement, "$1") {
			args = []any{string(metadataOrganization)}
		}
		if _, err := f.pool.Raw().Exec(f.ctx, statement, args...); err != nil {
			t.Fatal("seed exact provider links", err)
		}
	}
	raw := bytes.Repeat([]byte{1}, 16)
	if _, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, "org-test-basic", string(metadataOrganization), "provider", "2", "2", raw); err != nil {
		t.Fatal(err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	p := &roleRetirementWorkOwner{repository: repository, scope: organizationpg.SSOProviderDeletionRoleRetirementScope{TenantID: "org-test-basic", OrganizationID: metadataOrganization, ProviderID: "provider", CascadeID: identity.CascadeID(base64.RawURLEncoding.EncodeToString(raw)), CascadeGeneration: 1, SourceGeneration: 2, MappingVersion: 2}}
	return f, p
}

func roleRetirementSnapshot(t *testing.T, f *orgFixture) string {
	t.Helper()
	var snapshot string
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT jsonb_build_object(
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY tenant_id,organization_id,user_id) FROM organization.memberships m),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY tenant_id,organization_id) FROM organization.organizations o),
 'grants',(SELECT jsonb_agg(to_jsonb(g)-'retired_deletion_cascade_id' ORDER BY tenant_id,organization_id,user_id,provider_id) FROM organization.provider_role_grants g),
 'roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,organization_id,role_id) FROM organization.custom_roles r),
 'bindings',(SELECT jsonb_agg(to_jsonb(b) ORDER BY tenant_id,organization_id,user_id,role_id) FROM organization.role_bindings b),
 'domains',(SELECT jsonb_agg(to_jsonb(d) ORDER BY tenant_id,organization_id,claim_id) FROM organization.domain_claims d)
)::text`).Scan(&snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestSSOProviderDeletionRoleRetirementRejectsPostAdmissionWritesAndStaleScope(t *testing.T) {
	f, p := roleRetirementFixture(t)
	for _, statement := range []string{
		`INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids) SELECT tenant_id,organization_id,'owner',provider_id,provider_generation,mapping_version,1,flow_started_at,assertion_issued_at,role_ids FROM organization.provider_role_grants WHERE provider_id='provider' AND user_id='member'`,
		`UPDATE organization.provider_role_grants SET role_ids='{}' WHERE provider_id='provider' AND user_id='member'`,
		`DELETE FROM organization.provider_role_grants WHERE provider_id='provider' AND user_id='member'`,
		`UPDATE organization.provider_role_grants SET provider_id='reattached' WHERE provider_id='provider' AND user_id='member'`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, statement)
		assertProviderDeletionError(t, err, "23514")
	}
	original := p.scope
	for _, change := range []func(*organizationpg.SSOProviderDeletionRoleRetirementScope){
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.SourceGeneration++ },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.MappingVersion++ },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.CascadeID = "AgICAgICAgICAgICAgICAg" },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.ExpectedRevision++ },
	} {
		p.scope = original
		change(&p.scope)
		coordinator, command, plan := roleRetirementNativeCommand(t, f, p)
		if result, _ := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("stale or foreign retirement scope committed")
		}
	}
	var markers, checkpoints int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.provider_role_grants WHERE retired_deletion_cascade_id IS NOT NULL),(SELECT count(*) FROM organization.provider_role_retirements)`).Scan(&markers, &checkpoints); err != nil || markers != 0 || checkpoints != 0 {
		t.Fatal("rejected scope left retirement or progress", markers, checkpoints, err)
	}
}

func TestSSOProviderDeletionRoleRetirementNativeWorkBatchRollbackReplay(t *testing.T) {
	f, p := roleRetirementFixture(t)
	before := roleRetirementSnapshot(t, f)
	coordinator, command, plan := roleRetirementNativeCommand(t, f, p)
	p.denyFinal = true
	if result, _ := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("final denial committed retirement")
	}
	var retained, checkpoints int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.provider_role_grants WHERE retired_deletion_cascade_id IS NOT NULL),(SELECT count(*) FROM organization.provider_role_retirements)`).Scan(&retained, &checkpoints); err != nil || retained != 0 || checkpoints != 0 {
		t.Fatal("rollback left marker or progress", retained, checkpoints, err)
	}
	p.denyFinal = false
	for batch, count := range []uint16{64, 1} {
		coordinator, command, plan = roleRetirementNativeCommand(t, f, p)
		calls := p.applyCalls
		for range 2 {
			result, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
			if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("retirement batch or same-command replay", batch, err, result.Outcome, "apply", p.applyErr, "final", p.finalErr, "local result", p.result)
			}
		}
		if p.result.Retired != count || p.result.Revision != uint64(batch+1) || p.result.Exhausted != (batch == 1) || p.applyCalls != calls+1 {
			t.Fatal("batch bound, checkpoint or replay failed", fmt.Sprintf("%+v", p.result), p.applyCalls-calls)
		}
		p.scope.ExpectedRevision = p.result.Revision
	}
	if got := roleRetirementSnapshot(t, f); got != before {
		t.Fatal("retirement changed historical grant data, members or organization authority")
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.provider_role_grants WHERE provider_id='provider' AND retired_deletion_cascade_id IS NOT NULL`).Scan(&retained); err != nil || retained != 65 {
		t.Fatal("empty-role provider links were omitted", retained, err)
	}
	for _, statement := range []string{
		`UPDATE organization.provider_role_grants SET retired_deletion_cascade_id=NULL WHERE provider_id='provider'`,
		`UPDATE organization.provider_role_grants SET role_ids='{}' WHERE provider_id='provider'`,
		`DELETE FROM organization.provider_role_grants WHERE provider_id='provider'`,
		`UPDATE organization.provider_role_retirements SET after_user_id='',revision=revision+1`,
		`DELETE FROM organization.provider_role_retirements`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, statement)
		assertProviderDeletionError(t, err, "23514")
	}
}

func TestSSOProviderDeletionRoleRetirementFencesWritesStartedBeforeAdmission(t *testing.T) {
	f, _ := roleRetirementFixture(t)
	for index, tc := range []struct{ name, statement string }{
		{"insert", `INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids) SELECT tenant_id,organization_id,'owner',provider_id,provider_generation,mapping_version,1,flow_started_at,assertion_issued_at,role_ids FROM organization.provider_role_grants WHERE provider_id=$1 AND user_id='member'`},
		{"update", `UPDATE organization.provider_role_grants SET role_ids='{}' WHERE provider_id=$1 AND user_id='member'`},
		{"delete", `DELETE FROM organization.provider_role_grants WHERE provider_id=$1 AND user_id='member'`},
		{"move", `UPDATE organization.provider_role_grants SET provider_id='other-provider' WHERE provider_id=$1 AND user_id='member'`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := "concurrent-" + tc.name
			seedProviderRoleGrant(t, f, provider, []string{"reader"})
			// Destination has no matching target row for the move partition.
			if tc.name == "move" {
				if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM organization.provider_role_grants WHERE provider_id='other-provider'`); err != nil {
					t.Fatal(err)
				}
			}
			writer, err := f.pool.Raw().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Rollback(f.ctx)
			if _, err := writer.Exec(f.ctx, tc.statement, provider); err != nil {
				t.Fatal("pre-admission write", err)
			}
			cascade := bytes.Repeat([]byte{byte(index + 3)}, 16)
			if _, err := f.pool.Raw().Exec(f.ctx, projectProviderDeletion, "org-test-basic", string(metadataOrganization), provider, "2", "2", cascade); err != nil {
				t.Fatal("concurrent native deletion admission", err)
			}
			assertProviderDeletionError(t, writer.Commit(f.ctx), "23514")
			var count int64
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.provider_role_grants WHERE provider_id=$1 AND user_id='member' AND role_ids=ARRAY['reader'] AND retired_deletion_cascade_id IS NULL`, provider).Scan(&count); err != nil || count != 1 {
				t.Fatal("post-admission write changed original retained link", count, err)
			}
		})
	}
}

// The same-Work fence judges the observation by database time, whatever the
// application clock says. A clock that trails by an hour (expired at database
// time) cannot pass, while one that trails by 100ms still commits. Clocks that
// lead the database by more than the stamp lead are refused at observation.
func TestCredentialAuthorityFenceUsesDatabaseTimeNotApplicationClock(t *testing.T) {
	f, p := roleRetirementFixture(t)
	for _, offset := range []time.Duration{-time.Hour} {
		repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: offsetClock(offset)})
		if err != nil {
			t.Fatal(err)
		}
		p.repository, p.applyErr, p.finalErr = repository, nil, nil
		coordinator, command, plan := roleRetirementNativeCommand(t, f, p)
		if result, _ := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("application clock extended authority past database time", offset)
		}
		if denied := errors.Join(p.applyErr, p.finalErr); !errors.As(denied, &identity.ForbiddenError{}) {
			t.Fatal("skewed observation was not refused by the fence", offset, p.applyErr, p.finalErr)
		}
	}
	var markers int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.provider_role_grants WHERE retired_deletion_cascade_id IS NOT NULL`).Scan(&markers); err != nil || markers != 0 {
		t.Fatal("refused observation retired links", markers, err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: offsetClock(-100 * time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	p.repository = repository
	coordinator, command, plan := roleRetirementNativeCommand(t, f, p)
	if result, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("application clock 100ms behind the database was refused", err, result.Outcome, p.applyErr, p.finalErr)
	}
}
