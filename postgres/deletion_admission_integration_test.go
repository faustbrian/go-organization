//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// deletionAdmissionFixture installs request-key custody, the legal-hold state
// and the deletion cascade table on the selected lifecycle and deletion-proof
// owner fixture.
func deletionAdmissionFixture(t *testing.T) *ownerFixture {
	t.Helper()
	const archiveRestoreProfile, selectedDeletionProofTarget = true, true
	f := newOwnerFixture(t, archiveRestoreProfile, selectedDeletionProofTarget)
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("organization_deletion_admission")
	if err != nil {
		t.Fatal(err)
	}
	history, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: f.history, Version: 320}, Version: 321}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	holds, err := (organizationpg.OrganizationHoldMigrationSource{AddVersion: 330, ValidateVersion: 331}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	cascades, err := (organizationpg.DeletionCascadeMigrationSource{Version: 340}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	plans, err := (organizationpg.DeletionPlanIndexMigrationSource{Version: 350, LookupVersion: 351}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	closures, err := (organizationpg.DeletionClosureMigrationSource{Version: 360}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	manifests, err := (organizationpg.DeletionManifestMigrationSource{Version: 365}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := (organizationpg.DeletionAdmissionBindingMigrationSource{Version: 366}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(append(append(append(append(append(append(history[len(f.history):], holds...), cascades...), plans...), closures...), manifests...), bindings...)), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(f.ctx); err != nil {
		t.Fatal("deletion admission schema", err)
	}
	return f
}

type deletionCase struct {
	f       *ownerFixture
	tenant  string
	service *organizationpg.DeletionPlanService
	retain  organizationpg.DeletionPlanRequest
	digest  organization.DeletionPlanDigest
}

// archivedDeletionCase creates and archives the organization, backdates its
// archive past the restoration window when elapsed is set, and retains the
// deletion plan.
func archivedDeletionCase(t *testing.T, f *ownerFixture, elapsed bool, hold ...organization.OrganizationHoldChange) deletionCase {
	t.Helper()
	return archivedDeletionCaseWith(t, f, elapsed, nil, hold...)
}

// archivedDeletionCaseWith runs setup on the created organization before it
// is archived.
func archivedDeletionCaseWith(t *testing.T, f *ownerFixture, elapsed bool, setup func(tenant string), hold ...organization.OrganizationHoldChange) deletionCase {
	t.Helper()
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	if setup != nil {
		setup(tenant)
	}
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Archive), nil)
	if elapsed {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET lifecycle_changed_at=clock_timestamp()-interval '31 days' WHERE tenant_id=$1 AND organization_id=$2`, tenant, string(metadataOrganization)); err != nil {
			t.Fatal("backdate the archive past the restoration window", err)
		}
	}
	// The hold is initialized before the plan is retained: every hold change
	// advances the organization version, which a retained plan binds.
	for _, change := range hold {
		(deletionCase{f: f, tenant: tenant}).initializeHold(t, change)
	}
	view := lifecycleSnapshot(t, f, tenant)
	cascade, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("deletion-plan-retain"))
	if err != nil {
		t.Fatal(err)
	}
	retain := organizationpg.DeletionPlanRequest{Authentication: f.auth(tenant, "owner"), IdempotencyKey: key, Key: organization.DeletionPlanKey{TenantID: identity.TenantID(tenant), OrganizationID: metadataOrganization, CascadeID: cascade, Generation: 1}, OrganizationVersion: view.Organization.Version, CorrelationID: "deletion-plan", Proof: issueLifecycleProof(t, f.ctx, f.proofOwner, f.auth(tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete)}
	service := nativeDeletionPlanService(t, f)
	custody, err := service.Retain(f.ctx, retain)
	if err != nil {
		t.Fatal("retain the deletion plan", err)
	}
	_, plan, err := custody.Original()
	if err != nil {
		t.Fatal(err)
	}
	return deletionCase{f: f, tenant: tenant, service: service, retain: retain, digest: plan.Digest()}
}

func (d deletionCase) initializeHold(t *testing.T, change organization.OrganizationHoldChange) {
	t.Helper()
	source := organizationHoldNativeOwner(t, d.f, true)
	current := readOrganizationHold(t, d.f, source)
	if _, err := source.Change(d.f.ctx, organizationHoldRequest(t, d.f.auth(d.tenant, organizationHoldPrivacyAdmin), current.Record, change, "deletion-hold"), "127.0.0.1"); err != nil {
		t.Fatal("initialize the hold", err)
	}
}

func (d deletionCase) admit(t *testing.T, label string) (organizationpg.DeletionAdmissionResult, error) {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("deletion-admit-" + label))
	if err != nil {
		t.Fatal(err)
	}
	r := organizationpg.DeletionAdmissionRequest{Authentication: d.f.auth(d.tenant, "owner"), IdempotencyKey: key, OrganizationID: d.retain.Key.OrganizationID, OrganizationVersion: d.retain.OrganizationVersion, PlanDigest: d.digest, Proof: issueLifecycleProof(t, d.f.ctx, d.f.proofOwner, d.f.auth(d.tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete), Reason: "maintenance", CorrelationID: "deletion-admit"}
	return nativeDeletionPlanService(t, d.f).Admit(d.f.ctx, r, "127.0.0.1")
}

func (d deletionCase) cascades(t *testing.T) int {
	t.Helper()
	var n int
	if err := d.f.pool.Raw().QueryRow(d.f.ctx, `SELECT count(*) FROM organization.deletion_cascades WHERE tenant_id=$1 AND organization_id=$2`, d.tenant, string(metadataOrganization)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDeletionAdmissionAdmitsAnUnheldOrganizationOnce(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	before := lifecycleSnapshot(t, f, d.tenant)
	key, err := identity.NewIdempotencyKey([]byte("deletion-admit-once"))
	if err != nil {
		t.Fatal(err)
	}
	r := organizationpg.DeletionAdmissionRequest{Authentication: f.auth(d.tenant, "owner"), IdempotencyKey: key, OrganizationID: d.retain.Key.OrganizationID, OrganizationVersion: d.retain.OrganizationVersion, PlanDigest: d.digest, Proof: issueLifecycleProof(t, f.ctx, f.proofOwner, f.auth(d.tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete), Reason: "maintenance", CorrelationID: "deletion-admit"}
	first, err := nativeDeletionPlanService(t, f).Admit(f.ctx, r, "127.0.0.1")
	if err != nil || first.Receipt.Outcome != identity.CommitOutcomeCommitted || first.Receipt.Feature == nil || first.Receipt.Feature.Operation != organization.Delete.Descriptor() {
		t.Fatal("an unheld archived organization was not admitted for deletion", err)
	}
	if first.Cascade == nil || first.Cascade.CascadeID != d.retain.Key.CascadeID || first.Cascade.Generation != d.retain.Key.Generation || first.Cascade.Status != organization.CascadeDeletionPending || first.Cascade.Validate() != nil {
		t.Fatal("the admission did not report its deletion-pending cascade", first.Cascade)
	}
	if again, err := nativeDeletionPlanService(t, f).Admit(f.ctx, r, "127.0.0.1"); err != nil || !reflect.DeepEqual(again, first) {
		t.Fatal("a repeated admission changed its receipt", err)
	}
	// The admission's success audit carries the retaining plan's actor and
	// command, exactly as the plan index records them.
	var planActor, planCommand string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT actor_id,command_id FROM organization.deletion_plans WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::numeric`, d.tenant, string(d.retain.Key.CascadeID), strconv.FormatUint(d.retain.Key.Generation, 10)).Scan(&planActor, &planCommand); err != nil {
		t.Fatal("read the retained plan", err)
	}
	var audits int
	var auditActor, auditCommand string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),coalesce(min(convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,deletion.plan_actor}'),''),coalesce(min(convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,deletion.plan_command}'),'')
 FROM audit.records r
 WHERE convert_from(r.canonical_record,'UTF8')::jsonb #>> '{context,tenant_id}'=$1 AND convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,command.id}'=$2 AND r.action='identity.organization.delete' AND r.outcome=$3`, d.tenant, string(first.Receipt.Binding.CommandID), int16(audit.OutcomeSucceeded)).Scan(&audits, &auditActor, &auditCommand); err != nil {
		t.Fatal("read the admission audit", err)
	}
	if audits != 1 || planActor == "" || planCommand == "" || auditActor != planActor || auditCommand != planCommand {
		t.Fatal("the admission audit did not carry the retaining plan's actor and command", audits, planActor, planCommand, auditActor, auditCommand)
	}
	var state, version, status, holdVersion string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT o.state,o.version::text,d.status::text,d.hold_version::text FROM organization.organizations o JOIN organization.deletion_cascades d USING(tenant_id,organization_id) WHERE o.tenant_id=$1 AND o.organization_id=$2`, d.tenant, string(metadataOrganization)).Scan(&state, &version, &status, &holdVersion); err != nil {
		t.Fatal("read the admitted deletion", err)
	}
	if state != "archived" || version != strconv.FormatUint(before.Organization.Version+1, 10) || status != "5" || holdVersion != "1" || d.cascades(t) != 1 {
		t.Fatal("admission did not write exactly one deletion-pending cascade on the archived organization", state, version, status, holdVersion)
	}
	if _, err := d.admit(t, "second-key"); !errors.Is(err, organization.ErrConflict) && !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("a second admission of a pending deletion was not refused", err)
	}
	if d.cascades(t) != 1 {
		t.Fatal("a second admission wrote another cascade")
	}
}

func TestDeletionAdmissionRefusesHeldAndUninitializedHoldsAsAuditedOutcomes(t *testing.T) {
	for name, c := range map[string]struct {
		change *organization.OrganizationHoldChange
		want   error
	}{
		"uninitialized": {want: organization.ErrHoldUninitialized},
		"held":          {change: ptr(organization.OrganizationHoldInitializeHeld), want: organization.ErrForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			f := deletionAdmissionFixture(t)
			var holds []organization.OrganizationHoldChange
			if c.change != nil {
				holds = append(holds, *c.change)
			}
			d := archivedDeletionCase(t, f, true, holds...)
			key, err := identity.NewIdempotencyKey([]byte("deletion-admit-" + name))
			if err != nil {
				t.Fatal(err)
			}
			r := organizationpg.DeletionAdmissionRequest{Authentication: f.auth(d.tenant, "owner"), IdempotencyKey: key, OrganizationID: d.retain.Key.OrganizationID, OrganizationVersion: d.retain.OrganizationVersion, PlanDigest: d.digest, Proof: issueLifecycleProof(t, f.ctx, f.proofOwner, f.auth(d.tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete), Reason: "maintenance", CorrelationID: "deletion-admit"}
			if _, err := nativeDeletionPlanService(t, f).Admit(f.ctx, r, "127.0.0.1"); !errors.Is(err, c.want) {
				t.Fatal("the hold refusal mapped wrongly", err)
			}
			if _, err := nativeDeletionPlanService(t, f).Admit(f.ctx, r, "127.0.0.1"); !errors.Is(err, c.want) {
				t.Fatal("a repeated refused admission changed its outcome", err)
			}
			if d.cascades(t) != 0 {
				t.Fatal("a refused admission wrote a cascade")
			}
			// The refusal is a journaled terminal outcome with its audit.
			var audits int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM audit.records WHERE action='identity.organization.delete'`).Scan(&audits); err != nil || audits != 1 {
				t.Fatal("the refused admission was not audited exactly once", audits, err)
			}
			// A refusal's audit carries none of the success-only attributes.
			var carried int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM audit.records WHERE action='identity.organization.delete' AND (convert_from(canonical_record,'UTF8')::jsonb->'attributes') ?| ARRAY['deletion.plan_actor','deletion.plan_command']`).Scan(&carried); err != nil || carried != 0 {
				t.Fatal("a refused admission's audit carried plan attributes", carried, err)
			}
		})
	}
}

func TestDeletionAdmissionRefusesBeforeTheRestorationWindowEnds(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, false, organization.OrganizationHoldInitializeUnheld)
	if _, err := d.admit(t, "early"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("admission inside the restoration window was not refused", err)
	}
	if d.cascades(t) != 0 {
		t.Fatal("an early admission wrote a cascade")
	}
}

func TestDeletionAdmissionPendingDeletionRefusesRestore(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	if _, err := d.admit(t, "before-restore"); err != nil {
		t.Fatal(err)
	}
	restore := lifecycleCommand(t, f, d.tenant, organization.Restore)
	if _, err := f.service.Execute(f.ctx, restore); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("restore of an organization with a pending deletion was not refused", err)
	}
	if v := lifecycleSnapshot(t, f, d.tenant); v.LifecycleState != organization.LifecycleArchived {
		t.Fatal("the refused restore changed the organization", v.LifecycleState)
	}
}

func TestDeletionAdmissionSerializesWithAConcurrentHoldPlacement(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	unheld := readOrganizationHold(t, f, organizationHoldNativeOwner(t, f, true))
	// Hold the organization row so both commands queue behind it.
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err = tx.Exec(f.ctx, `SELECT 1 FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 FOR UPDATE`, d.tenant, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	deletion, placement := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := d.admit(t, "racing-deletion")
		deletion <- err
	}()
	go func() {
		_, err := organizationHoldNativeOwner(t, f, true).Change(f.ctx, organizationHoldRequest(t, f.auth(d.tenant, organizationHoldPrivacyAdmin), unheld.Record, organization.OrganizationHoldPlace, "racing-place"), "127.0.0.1")
		placement <- err
	}()
	time.Sleep(500 * time.Millisecond)
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	deleted, placed := <-deletion, <-placement
	held, _ := organizationHoldState(t, f, d.tenant)
	switch {
	case deleted == nil:
		// Deletion won: it recorded the unheld hold it was admitted against;
		// the later placement may still land on the archived organization.
		var holdVersion string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT hold_version::text FROM organization.deletion_cascades WHERE tenant_id=$1 AND organization_id=$2`, d.tenant, string(metadataOrganization)).Scan(&holdVersion); err != nil || holdVersion != "1" {
			t.Fatal("the admitted deletion did not record the unheld hold version", holdVersion, err)
		}
		if placed != nil && !errors.Is(placed, organization.ErrConflict) {
			t.Fatal("the placement after deletion failed for another reason", placed)
		}
	case placed == nil:
		// Placement won: the deletion must be refused and write nothing.
		if held != "held" || d.cascades(t) != 0 || !errors.Is(deleted, organization.ErrForbidden) && !errors.Is(deleted, organization.ErrConflict) {
			t.Fatal("a deletion was admitted after a hold was placed", deleted, held)
		}
	default:
		t.Fatal("neither the deletion nor the placement committed", deleted, placed)
	}
}

func ptr[T any](v T) *T { return &v }

// A placement decided against the pre-deletion hold record is refused once the
// deletion committed first; the deletion keeps the unheld version it recorded.
func TestDeletionAdmissionCommittedFirstRefusesAStalePlacement(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	unheld := readOrganizationHold(t, f, organizationHoldNativeOwner(t, f, true))
	if _, err := d.admit(t, "deletion-first"); err != nil {
		t.Fatal(err)
	}
	if _, err := organizationHoldNativeOwner(t, f, true).Change(f.ctx, organizationHoldRequest(t, f.auth(d.tenant, organizationHoldPrivacyAdmin), unheld.Record, organization.OrganizationHoldPlace, "late-place"), "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a placement decided before the deletion was not refused", err)
	}
	var holdVersion string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT hold_version::text FROM organization.deletion_cascades WHERE tenant_id=$1 AND organization_id=$2`, d.tenant, string(metadataOrganization)).Scan(&holdVersion); err != nil || holdVersion != "1" {
		t.Fatal("the deletion lost the unheld hold version it was admitted against", holdVersion, err)
	}
	if state, _ := organizationHoldState(t, f, d.tenant); state != "unheld" {
		t.Fatal("the refused placement changed the hold", state)
	}
}

// A placement that committed first leaves the retained plan stale: the
// deletion is refused and writes nothing.
func TestDeletionAdmissionAfterACommittedPlacementIsRefused(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	unheld := readOrganizationHold(t, f, organizationHoldNativeOwner(t, f, true))
	if _, err := organizationHoldNativeOwner(t, f, true).Change(f.ctx, organizationHoldRequest(t, f.auth(d.tenant, organizationHoldPrivacyAdmin), unheld.Record, organization.OrganizationHoldPlace, "place-first"), "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.admit(t, "after-place"); !errors.Is(err, organization.ErrConflict) && !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("a deletion after a committed placement was not refused", err)
	}
	if d.cascades(t) != 0 {
		t.Fatal("a deletion after a committed placement wrote a cascade")
	}
}

// A restore prepared before the admission is refused once the admission
// committed; a restore that commits first leaves the deletion refused.
func TestDeletionAdmissionAndRestoreRace(t *testing.T) {
	t.Run("admission first", func(t *testing.T) {
		f := deletionAdmissionFixture(t)
		d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
		restore := lifecycleCommand(t, f, d.tenant, organization.Restore)
		if _, err := d.admit(t, "admission-first"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Execute(f.ctx, restore); !errors.Is(err, organization.ErrConflict) && !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("a restore prepared before the admission was not refused", err)
		}
		if v := lifecycleSnapshot(t, f, d.tenant); v.LifecycleState != organization.LifecycleArchived || d.cascades(t) != 1 {
			t.Fatal("the refused restore changed the pending deletion", v.LifecycleState)
		}
	})
	t.Run("restore first", func(t *testing.T) {
		f := deletionAdmissionFixture(t)
		d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
		commitRole(t, f.orgFixture, lifecycleCommand(t, f, d.tenant, organization.Restore), nil)
		if _, err := d.admit(t, "after-restore"); err == nil {
			t.Fatal("a deletion of a restored organization was admitted")
		}
		if d.cascades(t) != 0 {
			t.Fatal("a refused deletion wrote a cascade")
		}
	})
}
