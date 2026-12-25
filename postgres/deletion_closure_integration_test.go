//go:build integration

package postgres_test

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
)

const deletionReconciler = "AAAAAAAAAAAAAAAAAAAACA"

type deletionClosePolicy struct{ allow bool }

func (p deletionClosePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if p.allow && c.Request.Subject.Kind == authorization.SubjectServiceAccount && string(c.Request.Subject.ID) == deletionReconciler && c.Request.Action == organizationpg.DeletionCloseAction && c.Request.Resource.Type == "organization" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: c.PolicyRevision}, nil
}

func deletionClosureService(t *testing.T, f *ownerFixture, allow bool) *organizationpg.DeletionClosureService {
	t.Helper()
	s, err := organizationpg.NewDeletionClosureService(slugNativeOperationService(t, f.service), organizationpg.DeletionClosureConfig{ActorID: deletionReconciler, Authorization: deletionClosePolicy{allow: allow}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// admittedDeletion returns an organization admitted for deletion with its
// cascade, from an Unheld hold.
func admittedDeletion(t *testing.T, f *ownerFixture, setup func(string)) (deletionCase, organization.LifecycleCascadeResult) {
	t.Helper()
	d := archivedDeletionCaseWith(t, f, true, setup, organization.OrganizationHoldInitializeUnheld)
	result, err := d.admit(t, "closure")
	if err != nil || result.Cascade == nil {
		t.Fatal("admit the deletion", err)
	}
	return d, *result.Cascade
}

var deletionEvidenceKey = func() identity.LifecycleAcknowledgementEvidenceKey {
	k, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{9})
	if err != nil {
		panic(err)
	}
	return k
}()

func (d deletionCase) acknowledge(t *testing.T, s *organizationpg.DeletionClosureService, cascade organization.LifecycleCascadeResult, consumer string, status identity.LifecycleAcknowledgementStatus, checkpoint uint64) error {
	t.Helper()
	return d.acknowledgeSpec(t, s, d.acknowledgementSpec(t, s, cascade, consumer, status, checkpoint))
}

// acknowledgementSpec names the admission's own lifecycle event, or a
// well-formed unrelated one when the cascade is not pending.
func (d deletionCase) acknowledgementSpec(t *testing.T, s *organizationpg.DeletionClosureService, cascade organization.LifecycleCascadeResult, consumer string, status identity.LifecycleAcknowledgementStatus, checkpoint uint64) identity.LifecycleAcknowledgementSpecV1 {
	t.Helper()
	event := strings.Repeat("0", 63) + "1"
	if _, admitted, err := s.AdmissionEvent(d.f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation); err == nil {
		event = admitted
	}
	spec := identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(cascade.CascadeID), Generation: cascade.Generation, ConsumerID: consumer, ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: event, EventSchemaMajor: 1, CheckpointVersion: checkpoint, MutationVersion: checkpoint, Status: status, OccurredAtMicroseconds: time.Now().UnixMicro()}
	if status != identity.LifecycleAcknowledgementApplied && status != identity.LifecycleAcknowledgementNotApplicable {
		spec.CheckpointVersion, spec.MutationVersion = 0, 0
	}
	switch status {
	case identity.LifecycleAcknowledgementPending:
		spec.LimitationCode = identity.LifecycleLimitationDependencyUnavailable
	case identity.LifecycleAcknowledgementLimited:
		spec.LimitationCode = identity.LifecycleLimitationExternalOperationUnsupported
	case identity.LifecycleAcknowledgementOutcomeUnknown:
		spec.LimitationCode = identity.LifecycleLimitationOutcomeUnknown
	}
	return spec
}

func (d deletionCase) acknowledgeSpec(t *testing.T, s *organizationpg.DeletionClosureService, spec identity.LifecycleAcknowledgementSpecV1) error {
	t.Helper()
	ack, err := identity.SealLifecycleAcknowledgementV1(spec, deletionEvidenceKey)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := d.f.pool.Raw().Begin(d.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(d.f.ctx)) }()
	if err = s.Acknowledge(d.f.ctx, tx, identity.TenantID(d.tenant), metadataOrganization, ack); err != nil {
		return err
	}
	return tx.Commit(d.f.ctx)
}

func (d deletionCase) acknowledgeAll(t *testing.T, s *organizationpg.DeletionClosureService, cascade organization.LifecycleCascadeResult, except string) {
	t.Helper()
	for _, consumer := range organization.OrganizationDeletionConsumers() {
		if consumer == except || slices.Contains(d.f.uninstalled, consumer) {
			continue
		}
		if err := d.acknowledge(t, s, cascade, consumer, identity.LifecycleAcknowledgementApplied, 7); err != nil {
			t.Fatal("acknowledge", consumer, err)
		}
	}
}

func (d deletionCase) close(t *testing.T, s *organizationpg.DeletionClosureService, cascade organization.LifecycleCascadeResult) (organizationpg.DeletionCloseResult, error) {
	t.Helper()
	return s.Close(d.f.ctx, organizationpg.DeletionCloseRequest{TenantID: identity.TenantID(d.tenant), OrganizationID: metadataOrganization, CascadeID: cascade.CascadeID, Generation: cascade.Generation, CorrelationID: "deletion-close"})
}

func (d deletionCase) organizationRow(t *testing.T) (state, name, slug, version string, active int) {
	t.Helper()
	if err := d.f.pool.Raw().QueryRow(d.f.ctx, `SELECT o.state,o.name,o.slug,o.version::text,(SELECT count(*)::int FROM organization.memberships m WHERE m.tenant_id=o.tenant_id AND m.organization_id=o.organization_id AND m.state='active') FROM organization.organizations o WHERE o.tenant_id=$1 AND o.organization_id=$2`, d.tenant, string(metadataOrganization)).Scan(&state, &name, &slug, &version, &active); err != nil {
		t.Fatal(err)
	}
	return
}

func TestDeletionClosureWaitsForEveryAcknowledgementThenDeletes(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, func(tenant string) { f.add(t, tenant, "member", organization.RoleMember, 1) })
	s := deletionClosureService(t, f, true)
	for _, statement := range []string{
		`INSERT INTO organization.team_identities(tenant_id,organization_id,team_id) VALUES($1,$2,'closure-team') ON CONFLICT DO NOTHING`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) VALUES($1,$2,'closure-team','Private team',1)`,
		`INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version) SELECT tenant_id,organization_id,'closure-team',user_id,'active',1,1 FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND role='member'`,
		`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements) VALUES($1,$2,'closure-role','Private role',1,'active','[]')`,
		`INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state) SELECT tenant_id,organization_id,'closure-role',user_id,1,1,'active' FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND role='member'`,
		`INSERT INTO organization.team_role_bindings(tenant_id,organization_id,team_id,role_id,version,state) VALUES($1,$2,'closure-team','closure-role',1,'active')`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, d.tenant, string(metadataOrganization)); err != nil {
			t.Fatal("seed organization data", err)
		}
	}
	_, _, slug, before, _ := d.organizationRow(t)
	// One missing and one pending acknowledgement each keep it pending.
	d.acknowledgeAll(t, s, cascade, "audit")
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending {
		t.Fatal("closed with a missing acknowledgement", got.Status, err)
	}
	if err := d.acknowledge(t, s, cascade, "audit", identity.LifecycleAcknowledgementPending, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending {
		t.Fatal("closed with a pending acknowledgement", got.Status, err)
	}
	if err := d.acknowledge(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 7); err != nil {
		t.Fatal(err)
	}
	got, err := d.close(t, s, cascade)
	if err != nil || got.Status != organization.CascadeDeleted || got.Receipt.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a fully acknowledged unheld deletion did not close as deleted", got.Status, err)
	}
	state, name, kept, version, active := d.organizationRow(t)
	if state != "deleted" || name != "deleted" || kept != slug || version == before || active != 0 {
		t.Fatal("the deleted tombstone is wrong", state, name, kept, version, active)
	}
	d.closureAudit(t, got, "deleted")
	var teamMembers, roleBindings, liveRoles, namedTeams, namedRoles int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*)::int FROM organization.team_memberships WHERE tenant_id=$1 AND state='active'),(SELECT count(*)::int FROM organization.role_bindings WHERE tenant_id=$1 AND state='active')+(SELECT count(*)::int FROM organization.team_role_bindings WHERE tenant_id=$1 AND state='active'),
 (SELECT count(*)::int FROM organization.custom_roles WHERE tenant_id=$1 AND state<>'deleted'),(SELECT count(*)::int FROM organization.teams WHERE tenant_id=$1 AND name<>'deleted'),(SELECT count(*)::int FROM organization.custom_roles WHERE tenant_id=$1 AND name<>'deleted')`, d.tenant).Scan(&teamMembers, &roleBindings, &liveRoles, &namedTeams, &namedRoles); err != nil || teamMembers+roleBindings+liveRoles+namedTeams+namedRoles != 0 {
		t.Fatal("the deletion left organization data", teamMembers, roleBindings, liveRoles, namedTeams, namedRoles, err)
	}
	// Closing again reports the existing closure and writes nothing.
	if again, err := d.close(t, s, cascade); err != nil || again.Status != organization.CascadeDeleted || again.Receipt.Receipt.Binding.CommandID != "" {
		t.Fatal("a repeated close changed", again.Status, err)
	}
	var closures, events int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*)::int FROM organization.deletion_closures WHERE tenant_id=$1),(SELECT count(*)::int FROM public.identity_outbox_bindings WHERE command_id=$2)`, d.tenant, rawCommand(t, got.Receipt.Receipt.Binding.CommandID)).Scan(&closures, &events); err != nil || closures != 1 || events != 1 {
		t.Fatal("the closure was not recorded once with its lifecycle event", closures, events, err)
	}
	// The tombstone is final, and acknowledgements after closure are refused.
	for name, statement := range map[string]string{
		"state":  `UPDATE organization.organizations SET state='archived' WHERE tenant_id=$1`,
		"name":   `UPDATE organization.organizations SET name='revived' WHERE tenant_id=$1`,
		"slug":   `UPDATE organization.organizations SET slug='freed-slug' WHERE tenant_id=$1`,
		"delete": `DELETE FROM organization.organizations WHERE tenant_id=$1`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, d.tenant); err == nil || !strings.Contains(err.Error(), "final") {
			t.Fatal("a deleted organization's", name, "changed", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES($1,'inserted-tombstone','inserted-tombstone','deleted','deleted',1,0,0)`, d.tenant); err == nil || !strings.Contains(err.Error(), "unheld closed cascade") {
		t.Fatal("a tombstone was inserted without a closure", err)
	}
	if err := d.acknowledge(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 8); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("an acknowledgement after closure was recorded", err)
	}
}

func TestDeletionClosureOfAHeldOrganizationKeepsItArchived(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	holds := organizationHoldNativeOwner(t, f, true)
	if _, err := holds.Change(f.ctx, organizationHoldRequest(t, f.auth(d.tenant, organizationHoldPrivacyAdmin), readOrganizationHold(t, f, holds).Record, organization.OrganizationHoldPlace, "closure-place"), "127.0.0.1"); err != nil {
		t.Fatal("place the hold", err)
	}
	got, err := d.close(t, s, cascade)
	if err != nil || got.Status != organization.CascadeArchivedHeld {
		t.Fatal("a held deletion did not close as archived-held", got.Status, err)
	}
	if state, name, _, _, active := d.organizationRow(t); state != "archived" || name == "deleted" || active == 0 {
		t.Fatal("archived-held erased data", state, name, active)
	}
	d.closureAudit(t, got, "archived-held")
	// A closed archived-held cascade no longer takes the organization's own
	// acknowledgement.
	if err := s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, deletionEvidenceKey); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("an archived-held cascade took the organization's acknowledgement", err)
	}
}

func TestDeletionClosureFencesAcknowledgementsAndAuthority(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	stale := cascade
	stale.Generation = 2
	if err := d.acknowledge(t, s, stale, "audit", identity.LifecycleAcknowledgementApplied, 7); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("an acknowledgement of another generation was recorded", err)
	}
	if err := d.acknowledge(t, s, cascade, "not-in-manifest", identity.LifecycleAcknowledgementApplied, 7); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("an acknowledgement outside the manifest was recorded", err)
	}
	for range 2 {
		if err := d.acknowledge(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 7); err != nil {
			t.Fatal("a duplicate acknowledgement was not idempotent", err)
		}
	}
	d.acknowledgeAll(t, s, cascade, "")
	if _, err := d.close(t, deletionClosureService(t, f, false), cascade); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("an unauthorized reconciler closed the deletion", err)
	}
	if _, err := d.close(t, s, stale); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a stale generation closed the deletion", err)
	}
	// The database refuses 'deleted' without a closure row.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='deleted' WHERE tenant_id=$1`, d.tenant); err == nil || !strings.Contains(err.Error(), "unheld closed cascade") {
		t.Fatal("an organization became deleted without a closure", err)
	}
	if state, _, _, _, _ := d.organizationRow(t); state != "archived" {
		t.Fatal("a refused close changed the organization", state)
	}
}

func TestDeletionClosureOrganizationAcknowledgesItsOwnAuthority(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	d.acknowledgeAll(t, s, cascade, "organization")
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending {
		t.Fatal("closed before the organization acknowledged", got.Status, err)
	}
	if err := s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, deletionEvidenceKey); err != nil {
		t.Fatal("the organization did not acknowledge its own authority", err)
	}
	if acknowledged, err := s.SettledConsumers(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation); err != nil || !slices.Contains(acknowledged, "organization") || !slices.Contains(acknowledged, "audit") {
		t.Fatal("the acknowledged consumers are not reported", acknowledged, err)
	}
	// A retried organization acknowledgement adds no row.
	if err := s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, deletionEvidenceKey); err != nil {
		t.Fatal("a repeated organization acknowledgement failed", err)
	}
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND consumer_id='organization'`, d.tenant).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("a repeated organization acknowledgement added a row", rows, err)
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeleted {
		t.Fatal("closure after every acknowledgement failed", got.Status, err)
	}
	if err := s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, deletionEvidenceKey); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("the organization acknowledged after closure", err)
	}
}

func rawCommand(t *testing.T, id identity.CommandID) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// closureAudit requires exactly one success audit of the closure, by the
// reconciler service account, carrying the declared outcome.
func (d deletionCase) closureAudit(t *testing.T, got organizationpg.DeletionCloseResult, outcome string) {
	t.Helper()
	var audits int
	var carried, actor string
	if err := d.f.pool.Raw().QueryRow(d.f.ctx, `SELECT count(*),coalesce(min(convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,organization.deletion_closure}'),''),coalesce(min(convert_from(r.canonical_record,'UTF8')::jsonb #>> '{actor,id}'),'')
 FROM audit.records r
 WHERE convert_from(r.canonical_record,'UTF8')::jsonb #>> '{context,tenant_id}'=$1 AND convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,command.id}'=$2 AND r.action='organization.deletion.close' AND r.outcome=$3`, d.tenant, string(got.Receipt.Receipt.Binding.CommandID), int16(audit.OutcomeSucceeded)).Scan(&audits, &carried, &actor); err != nil {
		t.Fatal("read the closure audit", err)
	}
	if audits != 1 || carried != outcome || actor != deletionReconciler {
		t.Fatal("the closure audit did not carry its outcome", audits, carried, actor)
	}
}

// An acknowledgement names the admission's own lifecycle event at the
// manifest's exact contract version; anything else is refused.
func TestDeletionClosureAcknowledgementsBindTheAdmission(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	for name, change := range map[string]func(*identity.LifecycleAcknowledgementSpecV1){
		"another event":    func(spec *identity.LifecycleAcknowledgementSpecV1) { spec.EventID = strings.Repeat("c", 63) + "1" },
		"another contract": func(spec *identity.LifecycleAcknowledgementSpecV1) { spec.ContractVersion = 2 },
	} {
		spec := d.acknowledgementSpec(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 7)
		change(&spec)
		if err := d.acknowledgeSpec(t, s, spec); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal(name, "was recorded", err)
		}
	}
	var recorded int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1`, d.tenant).Scan(&recorded); err != nil || recorded != 0 {
		t.Fatal("a refused acknowledgement was recorded", recorded, err)
	}
}

// The sealed newest acknowledgement decides, not arrival order: a redelivered
// older "applied" cannot override a newer limited or unknown outcome.
func TestDeletionClosureLatestAcknowledgementIsTheSealedNewest(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	d.acknowledgeAll(t, s, cascade, "audit")
	for _, status := range []identity.LifecycleAcknowledgementStatus{identity.LifecycleAcknowledgementLimited, identity.LifecycleAcknowledgementOutcomeUnknown} {
		if err := d.acknowledge(t, s, cascade, "audit", status, 0); err != nil {
			t.Fatal(status, err)
		}
		if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending {
			t.Fatal("closed beside a", status, "acknowledgement", got.Status, err)
		}
	}
	older := d.acknowledgementSpec(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 7)
	older.OccurredAtMicroseconds = time.Now().Add(-time.Hour).UnixMicro()
	if err := d.acknowledgeSpec(t, s, older); err != nil {
		t.Fatal(err)
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending {
		t.Fatal("a redelivered older acknowledgement closed the deletion", got.Status, err)
	}
	if err := d.acknowledge(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 9); err != nil {
		t.Fatal(err)
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeleted {
		t.Fatal("the newest applied acknowledgement did not close", got.Status, err)
	}
}

// An acknowledgement that starts while a closure holds the organization row
// waits for it, then sees the closure and is refused: none commits beside a
// closure that did not count it.
func TestDeletionClosureSerializesAcknowledgementsWithClosure(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	closing, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = closing.Rollback(context.WithoutCancel(f.ctx)) }()
	if _, err = closing.Exec(f.ctx, `SELECT 1 FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 FOR UPDATE`, d.tenant, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	if _, err = closing.Exec(f.ctx, `INSERT INTO organization.deletion_closures(tenant_id,organization_id,cascade_id,generation,status,organization_version,hold_version,command_id,closed_at) VALUES($1,$2,$3,$4::numeric,6,1,1,'AAAAAAAAAAAAAAAAAAAAAA',clock_timestamp())`,
		d.tenant, string(metadataOrganization), string(cascade.CascadeID), cascade.Generation); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- d.acknowledgeSpec(t, s, d.acknowledgementSpec(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 7))
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND pid<>pg_backend_pid())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the acknowledgement did not wait for the closure")
		}
		select {
		case err := <-done:
			t.Fatal("the acknowledgement finished beside an open closure", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err = closing.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, organization.ErrConflict) {
		t.Fatal("an acknowledgement committed beside a closure", err)
	}
	var recorded int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1`, d.tenant).Scan(&recorded); err != nil || recorded != 0 {
		t.Fatal("the acknowledgement was recorded after the closure", recorded, err)
	}
}

// The manifest is frozen per cascade at admission from the installed
// consumers: an uninstalled one is left out and cannot acknowledge, and one
// installed after admission never blocks the older cascade.
func TestDeletionClosureKeepsTheManifestFrozenAtAdmission(t *testing.T) {
	f := deletionAdmissionFixture(t)
	f.uninstalled = []string{"oauth-server/oidc"}
	d, cascade := admittedDeletion(t, f, nil)
	f.uninstalled = nil // the deployment installs it after admission
	s := deletionClosureService(t, f, true)
	var frozen int
	var external []string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int,coalesce(array_agg(consumer_id ORDER BY consumer_id) FILTER (WHERE external),'{}') FROM organization.deletion_cascade_consumers WHERE tenant_id=$1 AND cascade_id=$2`, d.tenant, string(cascade.CascadeID)).Scan(&frozen, &external); err != nil {
		t.Fatal(err)
	}
	if frozen != len(organization.OrganizationDeletionConsumers())-1 || !slices.Equal(external, organization.OrganizationDeletionExternalConsumers()) {
		t.Fatal("the admission did not freeze the installed manifest", frozen, external)
	}
	if err := d.acknowledge(t, s, cascade, "oauth-server/oidc", identity.LifecycleAcknowledgementApplied, 7); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("a consumer outside the frozen manifest acknowledged", err)
	}
	d.acknowledgeAll(t, s, cascade, "oauth-server/oidc")
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeleted {
		t.Fatal("a consumer installed after admission blocked the older cascade", got.Status, err)
	}
}

// waive records a waiver row as the privacy administrator's service will:
// the database admits it only for an external consumer of an unclosed
// deletion.
func (d deletionCase) waive(t *testing.T, cascade organization.LifecycleCascadeResult, consumer string) error {
	t.Helper()
	_, err := d.f.pool.Raw().Exec(d.f.ctx, `INSERT INTO organization.deletion_waivers(tenant_id,organization_id,cascade_id,generation,consumer_id,acknowledgement_digest,actor_id,purpose,command_id,waived_at)
SELECT tenant_id,organization_id,cascade_id,generation,consumer_id,digest,'privacy-admin','external-delete-unsupported','AAAAAAAAAAAAAAAAAAAAAA',clock_timestamp() FROM organization.deletion_acknowledgements
WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id=$3 ORDER BY occurred_at DESC LIMIT 1`, d.tenant, string(cascade.CascadeID), consumer)
	return err
}

// An external consumer's unsupported external delete, once waived, closes
// the deletion as completed locally with an external limitation; an unwaived
// one stays pending, and a local-authority consumer can never be waived.
func TestDeletionClosureCompletesLocallyWithAWaivedExternalLimitation(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	d.acknowledgeAll(t, s, cascade, "scim")
	if err := d.acknowledge(t, s, cascade, "scim", identity.LifecycleAcknowledgementLimited, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending {
		t.Fatal("an unwaived limitation closed the deletion", got.Status, err)
	}
	if err := d.acknowledge(t, s, cascade, "audit", identity.LifecycleAcknowledgementLimited, 0); err != nil {
		t.Fatal(err)
	}
	if err := d.waive(t, cascade, "audit"); err == nil || !strings.Contains(err.Error(), "only an external consumer") {
		t.Fatal("a local-authority consumer was waived", err)
	}
	if err := d.acknowledge(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 7); err != nil {
		t.Fatal(err)
	}
	if err := d.waive(t, cascade, "scim"); err != nil {
		t.Fatal("waive the external limitation", err)
	}
	got, err := d.close(t, s, cascade)
	if err != nil || got.Status != organization.CascadeCompletedLocalWithExternalLimitation {
		t.Fatal("a waived external limitation did not complete locally", got.Status, err)
	}
	if state, name, _, _, active := d.organizationRow(t); state != "deleted" || name != "deleted" || active != 0 {
		t.Fatal("the local deletion did not erase", state, name, active)
	}
	d.closureAudit(t, got, "completed-local-with-external-limitation")
	var before int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_waivers WHERE tenant_id=$1`, d.tenant).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := d.waive(t, cascade, "scim"); err == nil || !strings.Contains(err.Error(), "organization deletion is closed") {
		t.Fatal("a waiver was recorded after closure", err)
	}
	var after int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_waivers WHERE tenant_id=$1`, d.tenant).Scan(&after); err != nil || after != before {
		t.Fatal("a refused waiver after closure was recorded", before, after, err)
	}
}

// A waiver binds the exact limited acknowledgement it waived: a later
// limited acknowledgement with another digest is not waived by it.
func TestDeletionClosureWaiverBindsTheWaivedAcknowledgement(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	d.acknowledgeAll(t, s, cascade, "sso")
	if err := d.acknowledge(t, s, cascade, "sso", identity.LifecycleAcknowledgementLimited, 0); err != nil {
		t.Fatal(err)
	}
	if err := d.waive(t, cascade, "sso"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	if err := d.acknowledge(t, s, cascade, "sso", identity.LifecycleAcknowledgementLimited, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending {
		t.Fatal("a waiver of an earlier acknowledgement closed the deletion", got.Status, err)
	}
}

// A REPEATABLE READ consumer whose snapshot predates a closure is refused as
// a conflict, not left to commit beside it: its lock on the closed
// organization row fails serialization.
func TestDeletionClosureRefusesARepeatableReadAcknowledgementAfterClosure(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	spec := d.acknowledgementSpec(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 7)
	ack, err := identity.SealLifecycleAcknowledgementV1(spec, deletionEvidenceKey)
	if err != nil {
		t.Fatal(err)
	}
	consumer, err := f.pool.Raw().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = consumer.Rollback(context.WithoutCancel(f.ctx)) }()
	if _, err = consumer.Exec(f.ctx, `SELECT 1 FROM organization.organizations WHERE tenant_id=$1`, d.tenant); err != nil {
		t.Fatal(err)
	}
	// Another owner closes the deletion after the consumer's snapshot.
	if _, err = f.pool.Raw().Exec(f.ctx, `WITH closed AS (INSERT INTO organization.deletion_closures(tenant_id,organization_id,cascade_id,generation,status,organization_version,hold_version,command_id,closed_at) VALUES($1,$2,$3,$4::numeric,6,1,1,'AAAAAAAAAAAAAAAAAAAAAA',clock_timestamp()) RETURNING 1)
UPDATE organization.organizations SET version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND EXISTS(SELECT 1 FROM closed)`, d.tenant, string(metadataOrganization), string(cascade.CascadeID), cascade.Generation); err != nil {
		t.Fatal(err)
	}
	if err := s.Acknowledge(f.ctx, consumer, identity.TenantID(d.tenant), metadataOrganization, ack); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a repeatable-read acknowledgement after closure was not a conflict", err)
	}
}

// A future-dated acknowledgement cannot outrank later ones: the database
// refuses an occurred_at beyond a small clock skew.
func TestDeletionClosureRefusesAFutureDatedAcknowledgement(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	spec := d.acknowledgementSpec(t, s, cascade, "audit", identity.LifecycleAcknowledgementApplied, 7)
	spec.OccurredAtMicroseconds = time.Now().Add(time.Hour).UnixMicro()
	if err := d.acknowledgeSpec(t, s, spec); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("a future-dated acknowledgement was recorded", err)
	}
}

// Two reconcilers acknowledging the organization at once serialize on the
// frozen manifest row: exactly one acknowledgement row results.
func TestDeletionClosureOrganizationAcknowledgesOnceUnderConcurrency(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	holder, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.WithoutCancel(f.ctx)) }()
	if _, err = holder.Exec(f.ctx, `SELECT 1 FROM organization.deletion_cascade_consumers WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='organization' FOR UPDATE`, d.tenant, string(cascade.CascadeID)); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			errs <- s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, deletionEvidenceKey)
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND pid<>pg_backend_pid()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("both reconcilers did not wait on the manifest row", waiting)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err = holder.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal("a concurrent organization acknowledgement failed", err)
		}
	}
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND consumer_id='organization'`, d.tenant).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("concurrent reconcilers recorded more than one organization acknowledgement", rows, err)
	}
}

// An unsupported external delete is settled, waived or not: a reconciler
// does not re-run that consumer and replace the digest a waiver binds.
func TestDeletionClosureSettledConsumersIncludeUnsupportedExternalDeletes(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	if err := d.acknowledge(t, s, cascade, "scim", identity.LifecycleAcknowledgementLimited, 0); err != nil {
		t.Fatal(err)
	}
	if err := d.acknowledge(t, s, cascade, "sso", identity.LifecycleAcknowledgementOutcomeUnknown, 0); err != nil {
		t.Fatal(err)
	}
	if err := d.acknowledge(t, s, cascade, "audit", identity.LifecycleAcknowledgementLimited, 0); err != nil {
		t.Fatal(err)
	}
	settled, err := s.SettledConsumers(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation)
	if err != nil || !slices.Contains(settled, "scim") || slices.Contains(settled, "sso") || slices.Contains(settled, "audit") {
		t.Fatal("an unsupported external delete is not settled, or an unknown outcome or a limited local consumer is", settled, err)
	}
}
