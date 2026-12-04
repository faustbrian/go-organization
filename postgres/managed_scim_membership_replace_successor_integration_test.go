//go:build integration

package postgres_test

import (
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func applyManagedSCIMReplaceSuccessorMigration(t *testing.T, f directorySuccessorFixture) {
	t.Helper()
	steps, err := (organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 310}).Load(f.fixture.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load optional Replace successor expansion", err)
	}
	tx, err := f.fixture.pool.Raw().Begin(f.fixture.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.fixture.ctx)
	if _, err := tx.Exec(f.fixture.ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("apply optional Replace successor expansion", err)
	}
	if err := tx.Commit(f.fixture.ctx); err != nil {
		t.Fatal(err)
	}
}

func prepareManagedSCIMReplaceSuccessor(t *testing.T, f directorySuccessorFixture, source organizationpg.DirectoryMembershipSource) (*managedSCIMMembershipOwner, *kernel.Coordinator, identity.Command, kernel.CommandPlan) {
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
	update, err := organizationpg.NewManagedSCIMMembershipReplaceDeactivation(input, observed.ContributionActive, 31)
	if err != nil {
		t.Fatal(err)
	}
	replace := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.user-replace", SchemaID: "identity.scim.user-replace.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := kernel.ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim", Version: 1}
	owner := &managedSCIMMembershipOwner{repository: f.store, input: input, update: update, projectionVersion: 31, operation: &replace, descriptor: &descriptor, recordSuccessor: true}
	coordinator, command, plan := managedSCIMMembershipWork(t, f.fixture, owner)
	return owner, coordinator, command, plan
}

func TestManagedSCIMMembershipReplaceSuccessorMigrationPreservesInstalledDeleteHistoryAndBoundsLock(t *testing.T) {
	f := newManagedSCIMSuccessorFixture(t)
	_, _ = f.commit(t, f.source, false)
	original, deleted, _ := commitManagedSCIMSuccessor(t, f, f.source)
	readEffects := func() string {
		t.Helper()
		var effects string
		if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY command_id)::text FROM organization.command_effects e`).Scan(&effects); err != nil {
			t.Fatal(err)
		}
		return effects
	}
	before := readEffects()
	steps, err := (organizationpg.ManagedSCIMMembershipReplaceSuccessorMigrationSource{Version: 310}).Load(f.fixture.ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load forward expansion after installed DELETE history", err)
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
		t.Fatal("Replace expansion did not stop at its lock budget", err)
	}
	if err := tx.Rollback(f.fixture.ctx); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Rollback(f.fixture.ctx); err != nil {
		t.Fatal(err)
	}
	applyManagedSCIMReplaceSuccessorMigration(t, f)
	if readEffects() != before {
		t.Fatal("Replace expansion rewrote installed DELETE or legacy effects")
	}
	var validated bool
	if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT convalidated FROM pg_constraint WHERE conrelid='organization.command_effects'::regclass AND conname='organization_directory_successor_scope'`).Scan(&validated); err != nil || validated {
		t.Fatal("metadata-only expansion validated retained history", validated, err)
	}
	child, err := organizationpg.NewManagedSCIMDirectoryCommittedChild(f.source, f.recoverReceipt(t, deleted.Binding))
	if err != nil {
		t.Fatal("installed DELETE receipt lost constructor compatibility", err)
	}
	current := f.authorizedCurrentOwner(t)
	want := original
	want.Version = current.Version
	got, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, original, current, []organizationpg.DirectorySourceCommittedChild{child})
	if err != nil || got != want {
		t.Fatal("installed DELETE successor changed after expansion", got, err)
	}
	if _, err := organizationpg.NewManagedSCIMDirectoryCommittedReplaceChild(f.source, deleted); err == nil {
		t.Fatal("Replace-only constructor accepted a DELETE receipt")
	}
	second := f.source
	second.UserID, second.ResourceID = "second", "resource-second"
	_, _ = f.commit(t, second, false)
	_, nextDelete, _ := commitManagedSCIMSuccessor(t, f, second)
	if _, err := organizationpg.NewManagedSCIMDirectoryCommittedChild(second, nextDelete); err != nil {
		t.Fatal("existing DELETE writer stopped working after expansion", err)
	}
}

func TestManagedSCIMMembershipReplaceSuccessorRecoversOriginalAuthorityAfterRestartAndReplay(t *testing.T) {
	for _, scenario := range []string{"last-source", "other-source"} {
		t.Run(scenario, func(t *testing.T) {
			f := newManagedSCIMSuccessorFixture(t)
			applyManagedSCIMReplaceSuccessorMigration(t, f)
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
			owner, coordinator, command, plan := prepareManagedSCIMReplaceSuccessor(t, f, f.source)
			original := owner.input.Organization
			receipt, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
			if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != owner.FeatureOperations()[0] || receipt.Feature.BeforeVersion != 31 || receipt.Feature.AfterVersion != 32 {
				t.Fatal("Replace original Work did not commit its exact projection", receipt.Outcome, err)
			}
			replay, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
			if err != nil || !reflect.DeepEqual(replay, receipt) || owner.applyCalls != 1 {
				t.Fatal("exact Replace replay repeated original Work", owner.applyCalls, err)
			}
			wantVersion := original.Version
			if scenario == "last-source" {
				wantVersion++
			}
			var effects int
			if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT count(*) FROM organization.command_effects WHERE command_id=$1 AND operation='identity.scim.user-replace' AND before_version=31 AND after_version=32 AND directory_org_before=$2::numeric AND directory_org_after=$3::numeric AND directory_credential_version=$4::numeric`, string(receipt.Binding.CommandID), strconv.FormatUint(original.Version, 10), strconv.FormatUint(wantVersion, 10), strconv.FormatUint(original.CredentialVersion, 10)).Scan(&effects); err != nil || effects != 1 {
				t.Fatal("Replace did not retain exactly one original organization effect", effects, err)
			}
			after, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, f.source)
			if err != nil || after.ContributionActive {
				t.Fatal("Replace did not withdraw its exact source", err)
			}
			var sourceActive bool
			var sourceVersion string
			if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT active,version::text FROM organization.directory_membership_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND member_version=$4::numeric AND provider_id=$5 AND connection_id=$6 AND resource_id=$7`, string(f.source.TenantID), string(f.source.OrganizationID), string(f.source.UserID), strconv.FormatUint(before.Member.Version, 10), string(f.source.ProviderID), string(f.source.ConnectionID), string(f.source.ResourceID)).Scan(&sourceActive, &sourceVersion); err != nil || sourceActive || sourceVersion != strconv.FormatUint(before.ContributionVersion+1, 10) {
				t.Fatal("Replace did not retire the exact original membership-incarnation grant", sourceActive, sourceVersion, err)
			}
			if scenario == "last-source" {
				if after.Member.Active || after.Member.Version != before.Member.Version+1 || after.Member.AuthorizationVersion != before.Member.AuthorizationVersion+1 {
					t.Fatal("last-source Replace did not advance membership authority")
				}
			} else {
				retained, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, other)
				if err != nil || !retained.ContributionActive || retained.ContributionVersion != 1 || retained.Member != before.Member || after.Member != before.Member {
					t.Fatal("non-advancing Replace changed another source or membership", err)
				}
			}
			restarted, err := organizationpg.NewRepository(f.fixture.pool, organizationpg.Config{MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			f.store = restarted
			recovered := f.recoverReceipt(t, receipt.Binding)
			if !reflect.DeepEqual(recovered, receipt) {
				t.Fatal("fresh kernel recovery changed the committed Replace receipt")
			}
			child, err := organizationpg.NewManagedSCIMDirectoryCommittedReplaceChild(f.source, recovered)
			if err != nil {
				t.Fatal("exact Replace receipt did not construct a successor child", err)
			}
			if _, err := organizationpg.NewManagedSCIMDirectoryCommittedChild(f.source, recovered); err == nil {
				t.Fatal("existing DELETE-only constructor widened to Replace")
			}
			current := f.authorizedCurrentOwner(t)
			if current.Version != wantVersion || current.CredentialVersion != original.CredentialVersion {
				t.Fatal("Replace did not retain the exact organization and credential versions")
			}
			want := original
			want.Version = wantVersion
			got, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, original, current, []organizationpg.DirectorySourceCommittedChild{child})
			if err != nil || got != want {
				t.Fatal("Replace recovery changed original deadline, credential or authority", got, err)
			}
		})
	}
}

func TestManagedSCIMMembershipReplaceSuccessorRollsBackWithFailedOriginalWork(t *testing.T) {
	for _, scenario := range []string{"final-denial", "outbox-failure"} {
		t.Run(scenario, func(t *testing.T) {
			f := newManagedSCIMSuccessorFixture(t)
			applyManagedSCIMReplaceSuccessorMigration(t, f)
			_, _ = f.commit(t, f.source, false)
			before, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, f.source)
			if err != nil {
				t.Fatal(err)
			}
			owner, coordinator, command, plan := prepareManagedSCIMReplaceSuccessor(t, f, f.source)
			owner.denyFinal = scenario == "final-denial"
			if scenario == "outbox-failure" {
				if _, err := f.fixture.pool.Raw().Exec(f.fixture.ctx, `CREATE FUNCTION organization.reject_replace_successor_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'controlled Replace successor rollback'; END $$; CREATE TRIGGER reject_replace_successor_lifecycle BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION organization.reject_replace_successor_lifecycle()`); err != nil {
					t.Fatal(err)
				}
			}
			receipt, err := executeDirectoryTeamNative(f.fixture.ctx, coordinator, command, plan)
			if err == nil || receipt.Outcome != identity.CommitOutcomeNotCommitted || owner.applyCalls != 1 {
				t.Fatal("failed Replace original Work was not rolled back", receipt.Outcome, owner.applyCalls, err)
			}
			feature, _ := command.Feature()
			rawCommandID, err := base64.RawURLEncoding.Strict().DecodeString(string(feature.Binding.CommandID))
			if err != nil {
				t.Fatal(err)
			}
			var effects, audits, outboxes int
			if err := f.fixture.pool.Raw().QueryRow(f.fixture.ctx, `SELECT (SELECT count(*) FROM organization.command_effects WHERE command_id=$1),(SELECT count(*) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.command_id=$2 AND a.outcome=$3),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$2)`, string(feature.Binding.CommandID), rawCommandID, int16(audit.OutcomeSucceeded)).Scan(&effects, &audits, &outboxes); err != nil || effects != 0 || audits != 0 || outboxes != 0 {
				t.Fatal("failed Replace retained successor, successful audit or lifecycle effects", effects, audits, outboxes, err)
			}
			after, err := f.store.ObserveManagedSCIMDirectoryMembership(f.fixture.ctx, f.source)
			if err != nil || after != before {
				t.Fatal("failed Replace changed membership or its exact source", err)
			}
			current := f.authorizedCurrentOwner(t)
			if current.Version != owner.input.Organization.Version || current.CredentialVersion != owner.input.Organization.CredentialVersion {
				t.Fatal("failed Replace retained an organization authority advance")
			}
		})
	}
}
