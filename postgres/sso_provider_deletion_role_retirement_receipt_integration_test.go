//go:build integration

package postgres_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

type roleRetirementReceiptOwner struct {
	*roleRetirementWorkOwner
	recovered     kernel.RecoveryStatus
	recoveryCalls int
	retained      kernel.RecoveryWork
	foreignWriter bool
}

func (p *roleRetirementReceiptOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	var err error
	var owner kernel.FeatureExecutionContributor = p
	if p.foreignWriter {
		owner = &roleRetirementReceiptOwner{roleRetirementWorkOwner: p.roleRetirementWorkOwner}
	}
	p.result, err = p.repository.RetireSSOProviderRoleLinksWithReceipt(ctx, w, owner, c, p.scope, p.current)
	p.applyErr = err
	return identity.FeatureReceipt{Operation: p.FeatureOperations()[0], BeforeVersion: p.scope.ExpectedRevision, AfterVersion: p.result.Revision}, err
}

func (p *roleRetirementReceiptOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.denyFinal || c != p.command {
		return identity.ForbiddenError{}
	}
	return p.repository.RequireCredentialAuthority(ctx, w, p, p.current)
}

func (p *roleRetirementReceiptOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	p.recoveryCalls++
	p.retained = w
	foreign := &roleRetirementReceiptOwner{roleRetirementWorkOwner: p.roleRetirementWorkOwner}
	if status, err := p.repository.RecoverSSOProviderRoleRetirementReceipt(ctx, w, foreign, p.scope); err == nil || status != kernel.RecoveryUnknown {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	var err error
	p.recovered, err = p.repository.RecoverSSOProviderRoleRetirementReceipt(ctx, w, p, p.scope)
	return p.recovered, err
}

func roleReceiptFixture(t *testing.T) (*orgFixture, *roleRetirementReceiptOwner) {
	t.Helper()
	f, base := roleRetirementFixture(t)
	steps, err := (organizationpg.SSOProviderDeletionRoleRetirementReceiptMigrationSource{Version: 883}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("receipt schema", err)
		}
	}
	return f, &roleRetirementReceiptOwner{roleRetirementWorkOwner: base}
}

func roleReceiptNativeCommand(t *testing.T, f *orgFixture, p *roleRetirementReceiptOwner) (*kernel.Coordinator, identity.Command, kernel.CommandPlan) {
	t.Helper()
	_, command, plan := roleRetirementNativeCommand(t, f, p.roleRetirementWorkOwner)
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
	spec, _ := command.Feature()
	plan, err = coordinator.PrepareCommandPlan(spec.Binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	return coordinator, command, plan
}

func TestSSOProviderDeletionRoleRetirementReceiptRollbackReplayAndAdvance(t *testing.T) {
	f, p := roleReceiptFixture(t)
	coordinator, command, plan := roleReceiptNativeCommand(t, f, p)
	p.denyFinal = true
	spec, _ := command.Feature()
	if result, _ := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("denied final fence committed")
	}
	if receipt, found, err := p.repository.ObserveSSOProviderRoleRetirementReceipt(f.ctx, spec.Binding.CommandID, p.scope); err != nil || found || receipt != (organizationpg.SSOProviderDeletionRoleRetirementReceipt{}) {
		t.Fatal("rolled back Work retained receipt", receipt, found, err)
	}
	var markers, checkpoints, receipts int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.provider_role_grants WHERE retired_deletion_cascade_id IS NOT NULL),(SELECT count(*) FROM organization.provider_role_retirements),(SELECT count(*) FROM organization.provider_role_retirement_receipts)`).Scan(&markers, &checkpoints, &receipts); err != nil || markers != 0 || checkpoints != 0 || receipts != 0 {
		t.Fatal("borrowed rollback leaked effects", markers, checkpoints, receipts, err)
	}
	p.denyFinal = false
	originalScope := p.scope
	if terminal, found, err := p.repository.ObserveSSOProviderRoleRetirementTerminalReceipt(f.ctx, originalScope); err != nil || found || terminal != (organizationpg.SSOProviderDeletionRoleRetirementReceipt{}) {
		t.Fatal("unstarted checkpoint invented terminal receipt", terminal, found, err)
	}
	var first organizationpg.SSOProviderDeletionRoleRetirementReceipt
	var last organizationpg.SSOProviderDeletionRoleRetirementReceipt
	for batch := range 2 {
		coordinator, command, plan = roleReceiptNativeCommand(t, f, p)
		spec, _ = command.Feature()
		for range 2 {
			if result, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("receipt batch/replay failed", batch, result.Outcome, err, p.applyErr)
			}
		}
		receipt, found, err := p.repository.ObserveSSOProviderRoleRetirementReceipt(f.ctx, spec.Binding.CommandID, p.scope)
		if err != nil || !found || receipt.CommandID != spec.Binding.CommandID || receipt.Scope != p.scope || receipt.Result != p.result || receipt.Result.Retired != []uint16{64, 1}[batch] || receipt.Result.Exhausted != (batch == 1) {
			t.Fatal("receipt lost exact command batch", receipt, found, err)
		}
		if batch == 0 {
			first = receipt
		}
		last = receipt
		terminal, complete, err := p.repository.ObserveSSOProviderRoleRetirementTerminalReceipt(f.ctx, originalScope)
		if err != nil || complete != (batch == 1) || batch == 0 && terminal != (organizationpg.SSOProviderDeletionRoleRetirementReceipt{}) || batch == 1 && terminal != last {
			t.Fatal("server-selected terminal proof differs from exact batch", terminal, complete, err)
		}
		p.scope.ExpectedRevision = p.result.Revision
	}
	if got, found, err := p.repository.ObserveSSOProviderRoleRetirementReceipt(f.ctx, first.CommandID, originalScope); err != nil || !found || !reflect.DeepEqual(got, first) {
		t.Fatal("later batch overwrote original command evidence", got, found, err)
	}
	copy := first
	copy.Scope.ProviderID = "modified-copy"
	copy.Result.Retired = 0
	if got, found, err := p.repository.ObserveSSOProviderRoleRetirementReceipt(f.ctx, first.CommandID, originalScope); err != nil || !found || got != first {
		t.Fatal("caller mutation changed retained proof", copy, got, found, err)
	}
	checkpoint, found, err := p.repository.ObserveSSOProviderRoleRetirementCheckpoint(f.ctx, originalScope)
	if err != nil || !found || checkpoint.Revision != 2 || !checkpoint.Exhausted {
		t.Fatal("current checkpoint missing", checkpoint, found, err)
	}
	for _, change := range []func(*organizationpg.SSOProviderDeletionRoleRetirementScope){
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.TenantID = "other" },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.OrganizationID = "other" },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.ProviderID = "other" },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.CascadeID = "AgICAgICAgICAgICAgICAg" },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.CascadeGeneration++ },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.SourceGeneration++ },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.MappingVersion++ },
		func(s *organizationpg.SSOProviderDeletionRoleRetirementScope) { s.ExpectedRevision++ },
	} {
		foreign := originalScope
		change(&foreign)
		if got, found, err := p.repository.ObserveSSOProviderRoleRetirementReceipt(f.ctx, first.CommandID, foreign); err != nil || found || got != (organizationpg.SSOProviderDeletionRoleRetirementReceipt{}) {
			t.Fatal("foreign scope disclosed receipt", got, found, err)
		}
	}
	if got, found, err := p.repository.ObserveSSOProviderRoleRetirementReceipt(f.ctx, commandID(t), originalScope); err != nil || found || got != (organizationpg.SSOProviderDeletionRoleRetirementReceipt{}) {
		t.Fatal("advanced checkpoint invented missing command", got, found, err)
	}
	for _, statement := range []string{
		`UPDATE organization.provider_role_retirement_receipts SET retired_count=1`,
		`DELETE FROM organization.provider_role_retirement_receipts`,
		`TRUNCATE organization.provider_role_retirement_receipts`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, statement)
		assertProviderDeletionError(t, err, "23514")
	}
}

func TestSSOProviderDeletionRoleRetirementReceiptRejectsDescriptorAliasWriter(t *testing.T) {
	f, p := roleReceiptFixture(t)
	p.foreignWriter = true
	coordinator, command, plan := roleReceiptNativeCommand(t, f, p)
	if out, _ := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); out.Outcome == identity.CommitOutcomeCommitted || p.applyErr == nil {
		t.Fatal("foreign writer with matching descriptor committed", out.Outcome, p.applyErr)
	}
	var markers, checkpoints, receipts int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.provider_role_grants WHERE retired_deletion_cascade_id IS NOT NULL),(SELECT count(*) FROM organization.provider_role_retirements),(SELECT count(*) FROM organization.provider_role_retirement_receipts)`).Scan(&markers, &checkpoints, &receipts); err != nil || markers != 0 || checkpoints != 0 || receipts != 0 {
		t.Fatal("foreign writer left effects", markers, checkpoints, receipts, err)
	}
}

func roleReceiptRecoverPending(t *testing.T, f *orgFixture, p *roleRetirementReceiptOwner, coordinator *kernel.Coordinator) {
	t.Helper()
	spec, _ := p.command.Feature()
	b := spec.Binding
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, raw); err != nil {
		t.Fatal(err)
	}
	query := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
	caller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{
		Subject: authorization.Subject{ID: authorization.SubjectID(b.ActorID), Kind: b.ActorKind},
		Tenant:  authorization.TenantID(b.TenantID), Action: authorization.Action(b.OperationID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)},
	}}
	_, _ = coordinator.RecoverFeatureCommand(f.ctx, query, caller)
	if p.recoveryCalls != 1 {
		t.Fatal("native participant recovery not reached", p.recoveryCalls)
	}
	if status, err := p.repository.RecoverSSOProviderRoleRetirementReceipt(f.ctx, p.retained, p, p.scope); err == nil || status != kernel.RecoveryUnknown {
		t.Fatal("returned RecoveryWork remained usable", status, err)
	}
}

func TestSSOProviderDeletionRoleRetirementReceiptRecoveryExactPositiveAndAbsence(t *testing.T) {
	for _, scenario := range []string{"unstarted", "unchanged", "advanced-missing", "legacy-exhausted", "exact-after-advance", "foreign"} {
		t.Run(scenario, func(t *testing.T) {
			f, p := roleReceiptFixture(t)
			if scenario == "unchanged" {
				coordinator, command, plan := roleReceiptNativeCommand(t, f, p)
				if out, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal(err)
				}
				p.scope.ExpectedRevision = 1
			}
			coordinator, command, plan := roleReceiptNativeCommand(t, f, p)
			spec, _ := command.Feature()
			if _, _, err := coordinator.ReserveCommand(f.ctx, spec.Binding, command, plan); err != nil {
				t.Fatal("reserve original pending command", err)
			}
			want := kernel.RecoveryNotCommitted
			if scenario != "unstarted" && scenario != "unchanged" {
				// Establish real retained effects through the unchanged entry point.
				// Exact positive evidence is then seeded at this participant-only
				// boundary, leaving the coordinator's command pending deliberately.
				base := &roleRetirementWorkOwner{repository: p.repository, scope: p.scope}
				other, actual, actualPlan := roleRetirementNativeCommand(t, f, base)
				if out, err := executeDirectoryTeamNative(f.ctx, other, actual, actualPlan); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("establish unreceipted checkpoint", err)
				}
				want = kernel.RecoveryUnknown
				if scenario == "legacy-exhausted" {
					base.scope.ExpectedRevision = 1
					other, actual, actualPlan = roleRetirementNativeCommand(t, f, base)
					if out, err := executeDirectoryTeamNative(f.ctx, other, actual, actualPlan); err != nil || out.Outcome != identity.CommitOutcomeCommitted || !base.result.Exhausted {
						t.Fatal("establish legacy exhaustion", err, base.result)
					}
					if terminal, found, err := p.repository.ObserveSSOProviderRoleRetirementTerminalReceipt(f.ctx, p.scope); err != nil || found || terminal != (organizationpg.SSOProviderDeletionRoleRetirementReceipt{}) {
						t.Fatal("legacy exhaustion invented terminal command", terminal, found, err)
					}
				}
				if scenario == "exact-after-advance" || scenario == "foreign" {
					raw, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
					cascade, _ := base64.RawURLEncoding.DecodeString(string(p.scope.CascadeID))
					if _, err := f.pool.Raw().Exec(f.ctx, organizationpg.SSOProviderRoleRetirementReceiptTestSQL["insert"], string(p.scope.TenantID), string(p.scope.OrganizationID), string(p.scope.ProviderID), cascade, "1", "2", "2", raw, "0", "1", int64(64), false); err != nil {
						t.Fatal("seed participant evidence", err)
					}
					if scenario == "foreign" {
						p.scope.ProviderID = "other-provider"
					} else {
						base.scope.ExpectedRevision = 1
						other, actual, actualPlan = roleRetirementNativeCommand(t, f, base)
						if out, err := executeDirectoryTeamNative(f.ctx, other, actual, actualPlan); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
							t.Fatal("advance after exact receipt", err)
						}
						want = kernel.RecoveryCommitted
					}
				}
			}
			roleReceiptRecoverPending(t, f, p, coordinator)
			if p.recovered != want {
				t.Fatal("participant misclassified exact evidence", scenario, p.recovered, want)
			}
		})
	}
}
