//go:build integration

package postgres_test

import (
	"context"
	"reflect"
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

// This participant proves only the organization-owned guarded empty prefix.
// Its native command receipt is not an SSO consumer acknowledgement.
type providerDirectoryExhaustionOwner struct {
	repository                      *organizationpg.Repository
	scope                           organizationpg.SSOProviderDirectoryInventoryScope
	generation                      uint64
	current                         organization.CredentialAuthorityObservation
	command                         identity.Command
	borrowed                        kernel.Work
	applyCalls                      int
	applied, finalized, expireFinal bool
}

func (*providerDirectoryExhaustionOwner) Descriptor() kernel.ContributorDescriptor {
	return organizationpg.SSOProviderDirectoryExhaustionDescriptor()
}

func (*providerDirectoryExhaustionOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{organizationpg.SSOProviderDirectoryExhaustionOperation()}
}

func (p *providerDirectoryExhaustionOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Lifecycle == nil || *plan.Lifecycle != organizationpg.SSOProviderDirectoryExhaustionTransition() {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *providerDirectoryExhaustionOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	p.borrowed = w
	if err := p.repository.RequireSSOProviderDirectoryInventoryExhausted(ctx, w, p, c, p.scope, p.generation, p.current); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	if p.expireFinal {
		p.current.ValidUntil = p.current.ReadStartedAt
	}
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: 0, AfterVersion: 1}, nil
}

func (p *providerDirectoryExhaustionOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.repository.RequireSSOProviderDirectoryInventoryExhausted(ctx, w, p, c, p.scope, p.generation, p.current); err != nil {
		return err
	}
	p.finalized = true
	return nil
}

func (*providerDirectoryExhaustionOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func providerDirectoryExhaustionCommand(t *testing.T, f *orgFixture, p *providerDirectoryExhaustionOwner) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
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
	b := identity.CommandBinding{CommandID: commandID(t), TenantID: p.scope.TenantID, UserID: "owner", ActorID: "owner", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "sso", PolicyVersion: 1, CorrelationID: "provider-directory-exhaustion", RecordID: string(p.scope.CascadeID)}
	fields, err := p.scope.ExhaustionFields(p.generation)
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
	const subject = "provider_directory_exhaustion"
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "owner"}, Subject: audit.SubjectInput{Type: subject, ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, subject, record)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := organizationpg.SSOProviderDirectoryExhaustionTransition()
	plan, err := coordinator.PrepareCommandPlan(b, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, SubjectType: subject, Lifecycle: &lifecycle, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionClass: "protected", Required: true}}})
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, p.command, plan
}

func providerDirectoryExhaustionRetire(t *testing.T, f *orgFixture, scope organizationpg.SSOProviderDirectoryInventoryScope, teams bool) {
	t.Helper()
	query := `UPDATE organization.directory_membership_grants SET active=false,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND active`
	if teams {
		query = `UPDATE organization.directory_team_grants SET active=false,version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND active`
	}
	changed, err := f.pool.Raw().Exec(f.ctx, query, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID))
	if err != nil || changed.RowsAffected() == 0 {
		t.Fatal("retire actual selected active prefix without erasing history", err)
	}
}

func providerDirectoryExhaustionReject(t *testing.T, f *orgFixture, p *providerDirectoryExhaustionOwner, coordinator *kernel.Coordinator, command identity.Command, plan kernel.CommandPlan) {
	t.Helper()
	before := providerDirectoryFenceSnapshot(t, f, p.scope, false)
	if result, _ := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("unproved protected exhaustion committed")
	}
	if providerDirectoryFenceSnapshot(t, f, p.scope, false) != before {
		t.Fatal("exhaustion check changed directory history or native authority")
	}
	membershipRemovalEffects(t, f.ctx, f.pool, command, 0)
}

func TestSSOProviderDirectoryExhaustionRequiresBothCurrentEmptyPrefixesInsideNativeWork(t *testing.T) {
	f, repository, scope := providerDirectoryInventoryFixture(t)
	newOwner := func() *providerDirectoryExhaustionOwner {
		return &providerDirectoryExhaustionOwner{repository: repository, scope: scope, generation: 1}
	}
	t.Run("pending-teams", func(t *testing.T) {
		p := newOwner()
		coordinator, command, plan := providerDirectoryExhaustionCommand(t, f, p)
		if err := repository.RequireSSOProviderDirectoryInventoryExhausted(f.ctx, kernel.Work{}, p, command, scope, 1, p.current); err == nil {
			t.Fatal("zero Work granted exhaustion authority")
		}
		providerDirectoryExhaustionReject(t, f, p, coordinator, command, plan)
	})
	providerDirectoryExhaustionRetire(t, f, scope, true)
	t.Run("pending-membership-after-teams-retired", func(t *testing.T) {
		p := newOwner()
		coordinator, command, plan := providerDirectoryExhaustionCommand(t, f, p)
		providerDirectoryExhaustionReject(t, f, p, coordinator, command, plan)
	})
	providerDirectoryExhaustionRetire(t, f, scope, false)
	before := providerDirectoryFenceSnapshot(t, f, scope, false)
	page, err := repository.ObserveSSOProviderDirectoryInventory(f.ctx, scope, 2)
	if err != nil || page.More || len(page.Teams)+len(page.Memberships) != 0 || providerDirectoryFenceSnapshot(t, f, scope, false) != before {
		t.Fatal("empty preparation read mutated directory authority", err)
	}
	// An imported organization may predate the tenant mutex row created by
	// interactive membership writers. A settlement read must not create it.
	if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM organization.tenant_locks WHERE tenant_id=$1`, string(scope.TenantID)); err != nil {
		t.Fatal("establish legacy organization without a tenant mutex row", err)
	}
	p := newOwner()
	coordinator, command, plan := providerDirectoryExhaustionCommand(t, f, p)
	result, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || !p.applied || !p.finalized || providerDirectoryFenceSnapshot(t, f, scope, false) != before {
		t.Fatal("guarded empty scope did not pass unchanged in Apply and final check", err)
	}
	var tenantMutex bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM organization.tenant_locks WHERE tenant_id=$1)`, string(scope.TenantID)).Scan(&tenantMutex); err != nil || tenantMutex {
		t.Fatal("read-only exhaustion created a tenant mutex row", err)
	}
	if err := repository.RequireSSOProviderDirectoryInventoryExhausted(f.ctx, p.borrowed, p, command, scope, 1, p.current); err == nil {
		t.Fatal("expired original Work granted reusable exhaustion authority")
	}
	replay, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
	if err != nil || !reflect.DeepEqual(result, replay) || p.applyCalls != 1 || providerDirectoryFenceSnapshot(t, f, scope, false) != before {
		t.Fatal("original exhaustion replay repeated checks or changed domain state", err)
	}
	membershipRemovalEffects(t, f.ctx, f.pool, command, 1)
	var foreignTeams, foreignMemberships, retained int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM organization.directory_team_grants WHERE provider_id='other-provider' AND active),
 (SELECT count(*) FROM organization.directory_membership_grants WHERE provider_id='other-provider' AND active),
 (SELECT count(*) FROM organization.directory_membership_grants WHERE provider_id=$1 AND NOT active)`, string(scope.ProviderID)).Scan(&foreignTeams, &foreignMemberships, &retained); err != nil || foreignTeams != 1 || foreignMemberships != 1 || retained != 2 {
		t.Fatal("exhaustion erased retained history or selected a foreign active prefix", err)
	}
}

func TestSSOProviderDirectoryExhaustionRejectsStaleSourceAndAuthority(t *testing.T) {
	f, repository, scope := providerDirectoryInventoryFixture(t)
	providerDirectoryExhaustionRetire(t, f, scope, true)
	providerDirectoryExhaustionRetire(t, f, scope, false)
	for _, scenario := range []string{"source-generation", "mapping-version", "foreign-cascade", "organization-version", "credential-version", "changed-bound-generation", "expired-final-authority"} {
		t.Run(scenario, func(t *testing.T) {
			p := &providerDirectoryExhaustionOwner{repository: repository, scope: scope, generation: 1}
			switch scenario {
			case "source-generation":
				p.scope.SourceGeneration++
			case "mapping-version":
				p.scope.MappingVersion++
			case "foreign-cascade":
				p.scope.CascadeID = "AgICAgICAgICAgICAgICAg"
			case "expired-final-authority":
				p.expireFinal = true
			}
			coordinator, command, plan := providerDirectoryExhaustionCommand(t, f, p)
			switch scenario {
			case "organization-version":
				p.current.Version++
			case "credential-version":
				p.current.CredentialVersion++
			case "changed-bound-generation":
				p.generation++
			}
			providerDirectoryExhaustionReject(t, f, p, coordinator, command, plan)
			if scenario == "expired-final-authority" && !p.applied {
				t.Fatal("final expiry case did not first prove the current empty prefix")
			}
		})
	}
}

func TestSSOProviderDirectoryExhaustionRejectsPendingTeamWithoutMembershipWork(t *testing.T) {
	f, repository, scope := providerDirectoryInventoryFixture(t)
	providerDirectoryExhaustionRetire(t, f, scope, false)
	page, err := repository.ObserveSSOProviderDirectoryInventory(f.ctx, scope, 8)
	if err != nil || len(page.Teams) != 3 || len(page.Memberships) != 0 || page.More {
		t.Fatal("team-only pending prefix fixture", err)
	}
	p := &providerDirectoryExhaustionOwner{repository: repository, scope: scope, generation: 1}
	coordinator, command, plan := providerDirectoryExhaustionCommand(t, f, p)
	providerDirectoryExhaustionReject(t, f, p, coordinator, command, plan)
}

func TestSSOProviderDirectoryExhaustionRejectsMissingProtectionDespiteEmptyInventory(t *testing.T) {
	for _, scenario := range []struct {
		name         string
		damage       string
		invalidIndex string
	}{
		{"disabled-membership-guard", `ALTER TABLE organization.directory_membership_grants DISABLE TRIGGER organization_directory_membership_provider_inventory_guard`, ""},
		{"missing-membership-guard", `DROP TRIGGER organization_directory_membership_provider_inventory_guard ON organization.directory_membership_grants`, ""},
		{"disabled-team-guard", `ALTER TABLE organization.directory_team_grants DISABLE TRIGGER organization_directory_team_provider_inventory_guard`, ""},
		{"missing-team-guard", `DROP TRIGGER organization_directory_team_provider_inventory_guard ON organization.directory_team_grants`, ""},
		{"invalid-membership-index", `DROP INDEX organization.organization_directory_membership_provider_inventory`, "organization_directory_membership_provider_inventory"},
		{"invalid-team-index", `DROP INDEX organization.organization_directory_team_provider_inventory`, "organization_directory_team_provider_inventory"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f, repository, scope := providerDirectoryInventoryFixture(t)
			providerDirectoryExhaustionRetire(t, f, scope, true)
			providerDirectoryExhaustionRetire(t, f, scope, false)
			if _, err := f.pool.Raw().Exec(f.ctx, scenario.damage); err != nil {
				t.Fatal("construct task-owned interrupted protection fixture", err)
			}
			if scenario.invalidIndex != "" {
				query := `CREATE UNIQUE INDEX CONCURRENTLY organization_directory_membership_provider_inventory ON organization.directory_membership_grants(tenant_id,organization_id,provider_id)`
				if scenario.name == "invalid-team-index" {
					query = `CREATE UNIQUE INDEX CONCURRENTLY organization_directory_team_provider_inventory ON organization.directory_team_grants(tenant_id,organization_id,provider_id)`
				}
				// A failed concurrent build leaves a real invalid index artifact;
				// no catalog flag is forged to manufacture that state.
				_, err := f.pool.Raw().Exec(f.ctx, query)
				assertProviderDeletionError(t, err, "23505")
				var invalid bool
				if err := f.pool.Raw().QueryRow(f.ctx, `SELECT NOT indisvalid FROM pg_catalog.pg_index WHERE indexrelid=pg_catalog.to_regclass($1)`, "organization."+scenario.invalidIndex).Scan(&invalid); err != nil || !invalid {
					t.Fatal("failed concurrent build did not retain its invalid index", err)
				}
			}
			page, err := repository.ObserveSSOProviderDirectoryInventory(f.ctx, scope, 2)
			if err != nil || page.More || len(page.Teams)+len(page.Memberships) != 0 {
				t.Fatal("protection failure case requires an actually empty preparation inventory", err)
			}
			p := &providerDirectoryExhaustionOwner{repository: repository, scope: scope, generation: 1}
			coordinator, command, plan := providerDirectoryExhaustionCommand(t, f, p)
			providerDirectoryExhaustionReject(t, f, p, coordinator, command, plan)
		})
	}
}
