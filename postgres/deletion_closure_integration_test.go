//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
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
	s, err := organizationpg.NewDeletionClosureService(slugNativeOperationService(t, f.service), organizationpg.DeletionClosureConfig{ActorID: deletionReconciler, Authorization: deletionClosePolicy{allow: allow}, ConsumerKeys: deletionConsumerKeys()})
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

// consumerEvidenceKey is the stand-in consumer's own evidence key: each
// consumer seals with a key no other consumer holds.
func consumerEvidenceKey(consumer string) identity.LifecycleAcknowledgementEvidenceKey {
	k, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, sha256.Sum256([]byte("deletion-acknowledgement\x00"+consumer)))
	if err != nil {
		panic(err)
	}
	return k
}

// consumerKeyAtVersion is consumer's stand-in material under another version.
func consumerKeyAtVersion(t *testing.T, consumer string, version uint32) identity.LifecycleAcknowledgementEvidenceKey {
	t.Helper()
	k, err := identity.NewLifecycleAcknowledgementEvidenceKey(version, sha256.Sum256([]byte("deletion-acknowledgement\x00"+consumer)))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// deletionConsumerKeys gives every catalog consumer, and the stand-in
// outside the manifest, its own key.
func deletionConsumerKeys() map[string][]identity.LifecycleAcknowledgementEvidenceKey {
	keys := map[string][]identity.LifecycleAcknowledgementEvidenceKey{"not-in-manifest": {consumerEvidenceKey("not-in-manifest")}}
	for _, consumer := range organization.OrganizationDeletionConsumers() {
		keys[consumer] = []identity.LifecycleAcknowledgementEvidenceKey{consumerEvidenceKey(consumer)}
	}
	return keys
}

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
	ack, err := identity.SealLifecycleAcknowledgementV1(spec, consumerEvidenceKey(spec.ConsumerID))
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
	if err := s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("organization")); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("an archived-held cascade took the organization's acknowledgement", err)
	}
	// It is no longer pending: a reconciler finds no admission event to run
	// consumers under, and a repeat close answers the same closure.
	if _, _, err := s.AdmissionEvent(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("an archived-held cascade still reported its admission event", err)
	}
	if again, err := d.close(t, s, cascade); err != nil || again.Status != organization.CascadeArchivedHeld {
		t.Fatal("a repeat close did not answer the archived-held closure", again.Status, err)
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
	if err := s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("organization")); err != nil {
		t.Fatal("the organization did not acknowledge its own authority", err)
	}
	if acknowledged, err := s.SettledConsumers(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation); err != nil || !slices.Contains(acknowledged, "organization") || !slices.Contains(acknowledged, "audit") {
		t.Fatal("the acknowledged consumers are not reported", acknowledged, err)
	}
	// A retried organization acknowledgement adds no row.
	if err := s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("organization")); err != nil {
		t.Fatal("a repeated organization acknowledgement failed", err)
	}
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND consumer_id='organization'`, d.tenant).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("a repeated organization acknowledgement added a row", rows, err)
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeleted {
		t.Fatal("closure after every acknowledgement failed", got.Status, err)
	}
	if err := s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("organization")); !errors.Is(err, organization.ErrConflict) {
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
	ack, err := identity.SealLifecycleAcknowledgementV1(spec, consumerEvidenceKey(spec.ConsumerID))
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
			errs <- s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("organization"))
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

func TestDeletionClosureAuthorizationRemovesBindingsInBatchesThenAcknowledges(t *testing.T) {
	f := deletionAdmissionFixture(t)
	installDeletionGrantTables(t, f)
	d, cascade := admittedDeletion(t, f, func(tenant string) {
		for i, user := range []string{"member", "second", "outsider"} {
			f.add(t, tenant, user, organization.RoleMember, uint64(i+1))
		}
	})
	s := deletionClosureService(t, f, true)
	seedDeletionGrants(t, f, d.tenant)
	// live counts every grant the authorization consumer must remove, one
	// table at a time.
	live := func() []int {
		t.Helper()
		var roles, teamRoles, custom, provider, directory, directoryTeam int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*)::int FROM organization.role_bindings WHERE tenant_id=$1 AND state='active'),
 (SELECT count(*)::int FROM organization.team_role_bindings WHERE tenant_id=$1 AND state='active'),
 (SELECT count(*)::int FROM organization.custom_roles WHERE tenant_id=$1 AND state='active'),
 (SELECT count(*)::int FROM organization.provider_role_grants WHERE tenant_id=$1 AND cardinality(role_ids)>0),
 (SELECT count(*)::int FROM organization.directory_membership_grants WHERE tenant_id=$1 AND active),
 (SELECT count(*)::int FROM organization.directory_team_role_grants WHERE tenant_id=$1)`, d.tenant).Scan(&roles, &teamRoles, &custom, &provider, &directory, &directoryTeam); err != nil {
			t.Fatal(err)
		}
		return []int{roles, teamRoles, custom, provider, directory, directoryTeam}
	}
	// Another consumer's key is forbidden before any grant is removed.
	seeded := live()
	if _, err := s.AcknowledgeAuthorization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("organization"), 1000); !errors.Is(err, organization.ErrForbidden) || !slices.Equal(live(), seeded) {
		t.Fatal("a foreign key removed grants or was not forbidden", err, live(), seeded)
	}
	active := func() (bindings, acks int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*)::int FROM organization.role_bindings WHERE tenant_id=$1 AND state='active')+(SELECT count(*)::int FROM organization.team_role_bindings WHERE tenant_id=$1 AND state='active'),
 (SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND consumer_id='authorization')`, d.tenant).Scan(&bindings, &acks); err != nil {
			t.Fatal(err)
		}
		return
	}
	acknowledge := func(limit int) (bool, error) {
		return s.AcknowledgeAuthorization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("authorization"), limit)
	}
	for _, limit := range []int{0, 1001} {
		if _, err := acknowledge(limit); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("an out-of-range batch limit was accepted", limit, err)
		}
	}
	d.acknowledgeAll(t, s, cascade, "authorization")
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending {
		t.Fatal("closed before authorization acknowledged", got.Status, err)
	}
	// Batches of two remove the grants in table order, each table keeping
	// its row until the batch reaches it, and acknowledge nothing; the call
	// that finds none acknowledges.
	for _, want := range [][]int{{1, 1, 2, 1, 1, 1}, {0, 0, 2, 1, 1, 1}, {0, 0, 0, 1, 1, 1}, {0, 0, 0, 0, 0, 1}} {
		if want[0] == 1 {
			if got := live(); !slices.Equal(got, []int{3, 1, 2, 1, 1, 1}) {
				t.Fatal("the seeded grants are wrong", got)
			}
			remaining, err := acknowledge(2)
			if got := live(); err != nil || !remaining || !slices.Equal(got, want) {
				t.Fatal("the first batch did not remove two role bindings", remaining, got, err)
			}
			continue
		}
		remaining, err := acknowledge(2)
		if got, acks := live(), func() int { _, n := active(); return n }(); err != nil || !remaining || !slices.Equal(got, want) || acks != 0 {
			t.Fatal("a batch did not remove at most its limit in table order without acknowledging", remaining, got, want, acks, err)
		}
	}
	// The last grant leaves the batch short, and the emptiness check then
	// lets this call acknowledge.
	if remaining, err := acknowledge(2); err != nil || remaining || !slices.Equal(live(), []int{0, 0, 0, 0, 0, 0}) {
		t.Fatal("the final batch did not remove the last grant and acknowledge", remaining, err)
	}
	if settled, err := s.SettledConsumers(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation); err != nil || !slices.Contains(settled, "authorization") {
		t.Fatal("authorization is not settled", settled, err)
	}
	if remaining, err := acknowledge(2); err != nil || remaining {
		t.Fatal("a repeated acknowledgement failed", remaining, err)
	}
	if _, acks := active(); acks != 1 {
		t.Fatal("a repeated acknowledgement added a row", acks)
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeleted {
		t.Fatal("closure after the authorization acknowledgement failed", got.Status, err)
	}
	if _, err := acknowledge(2); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("authorization acknowledged after closure", err)
	}
}

// installDeletionGrantTables adds the provider and directory grant tables the
// authorization consumer removes, which the lifecycle fixture leaves out.
func installDeletionGrantTables(t *testing.T, f *ownerFixture) {
	t.Helper()
	var steps []migrations.Migration
	for _, source := range []migrations.Source{
		organizationpg.ProviderRoleGrantMigrationSource{Version: 1},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 2},
		organizationpg.ProviderRoleSourceDeletionMigrationSource{Version: 3, ValidationVersion: 4},
		organizationpg.SSOProviderDeletionRoleRetirementMigrationSource{Version: 5, ValidationVersion: 6, IndexVersion: 7},
		organizationpg.DirectoryMembershipMigrationSource{Version: 8},
		organizationpg.DirectoryTeamGrantMigrationSource{Version: 9},
		organizationpg.DirectoryTeamRoleMigrationSource{Version: 10},
	} {
		loaded, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, loaded...)
	}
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
	if backend, err = backend.ForNamespace("organization_deletion_grants"); err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(steps), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(f.ctx); err != nil {
		t.Fatal("deletion grant tables", err)
	}
}

// seedDeletionGrants gives the organization one live row in every grant table
// the authorization consumer removes, two custom roles and three role
// bindings. Only closure-role grants anything (document.read on "one"); the
// members' direct bindings hold the empty direct-role, so the provider and
// directory grants are the only paths to that permission.
func seedDeletionGrants(t *testing.T, f *ownerFixture, tenant string) {
	t.Helper()
	// The grants belong to the member the permission checks authenticate.
	args := func(statement string) []any {
		if strings.Contains(statement, "$3") {
			return []any{tenant, string(metadataOrganization), transferUser("member")}
		}
		return []any{tenant, string(metadataOrganization)}
	}
	for _, statement := range []string{
		`INSERT INTO organization.team_identities(tenant_id,organization_id,team_id) VALUES($1,$2,'closure-team') ON CONFLICT DO NOTHING`,
		`INSERT INTO organization.teams(tenant_id,organization_id,team_id,name,version) VALUES($1,$2,'closure-team','Private team',1)`,
		`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements) VALUES($1,$2,'closure-role','Private role',1,'active','[{"PermissionID":"document-read","ResourceID":"one","Effect":1}]')`,
		`INSERT INTO organization.custom_roles(tenant_id,organization_id,role_id,name,version,state,statements) VALUES($1,$2,'direct-role','Direct role',1,'active','[]')`,
		`INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state) SELECT tenant_id,organization_id,'direct-role',user_id,1,1,'active' FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND role='member'`,
		`INSERT INTO organization.team_role_bindings(tenant_id,organization_id,team_id,role_id,version,state) VALUES($1,$2,'closure-team','closure-role',1,'active')`,
		`INSERT INTO organization.provider_role_sources(tenant_id,organization_id,provider_id,generation,mapping_version,active) VALUES($1,$2,'closure-provider',1,2,true)`,
		`INSERT INTO organization.provider_role_grants(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids) SELECT $1::text,$2::text,$3::text,'closure-provider',1,2,1,now(),now(),ARRAY['closure-role']`,
		`INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) SELECT $1::text,$2::text,$3::text,1,'closure-provider','closure-connection','closure-resource',1,true`,
		`INSERT INTO organization.directory_team_grants(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active) SELECT $1::text,$2::text,'closure-provider','closure-connection','closure-group','closure-team',$3::text,1,1,true`,
		`INSERT INTO organization.directory_team_role_grants(tenant_id,organization_id,user_id,provider_id,connection_id,group_id,team_id,member_resource_id,role_id,grant_version,binding_version,provider_version,mapping_version,connection_version) SELECT $1::text,$2::text,$3::text,'closure-provider','closure-connection','closure-group','closure-team','closure-resource','closure-role',1,1,1,2,1`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, args(statement)...); err != nil {
			t.Fatal("seed organization data", statement, err)
		}
	}
}

func TestDeletionClosureAuthorizationOnlyRevokesUnderAHold(t *testing.T) {
	for _, hold := range []string{"held", "unknown"} {
		t.Run(hold, func(t *testing.T) { proveAuthorizationOnlyRevokes(t, hold) })
	}
}

// proveAuthorizationOnlyRevokes places a hold, or forces the unknown state
// no native flow reaches after admission, and checks the consumer keeps every
// record it would otherwise erase and acknowledges nothing.
func proveAuthorizationOnlyRevokes(t *testing.T, hold string) {
	t.Helper()
	f := deletionAdmissionFixture(t)
	installDeletionGrantTables(t, f)
	d, cascade := admittedDeletion(t, f, func(tenant string) {
		for i, user := range []string{"member", "second", "outsider"} {
			f.add(t, tenant, user, organization.RoleMember, uint64(i+1))
		}
		seedDeletionGrants(t, f, tenant)
		// While the organization is active, each grant path alone allows.
		for name, check := range grantPermissionChecks(t, f) {
			if decision, err := check(tenant); err != nil || decision.Outcome != authorization.Allow {
				t.Fatal("an active organization's grant did not allow", name, decision.Outcome, err)
			}
		}
	})
	s := deletionClosureService(t, f, true)
	d.acknowledgeAll(t, s, cascade, "authorization")
	if hold == "held" {
		holds := organizationHoldNativeOwner(t, f, true)
		if _, err := holds.Change(f.ctx, organizationHoldRequest(t, f.auth(d.tenant, organizationHoldPrivacyAdmin), readOrganizationHold(t, f, holds).Record, organization.OrganizationHoldPlace, "authorization-place"), "127.0.0.1"); err != nil {
			t.Fatal("place the hold", err)
		}
	} else {
		// The hold guard refuses a return to unknown; bypass it only to reach
		// the state the consumer must still treat as held.
		for _, statement := range []string{
			`ALTER TABLE organization.organizations DISABLE TRIGGER organization_legal_hold_guard`,
			`UPDATE organization.organizations SET deletion_legal_hold=NULL,deletion_legal_hold_version=NULL WHERE tenant_id=$1`,
			`ALTER TABLE organization.organizations ENABLE TRIGGER organization_legal_hold_guard`,
		} {
			var args []any
			if strings.Contains(statement, "$1") {
				args = []any{d.tenant}
			}
			if _, err := f.pool.Raw().Exec(f.ctx, statement, args...); err != nil {
				t.Fatal("force an unknown hold", err)
			}
		}
	}
	remaining, err := s.AcknowledgeAuthorization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("authorization"), 1000)
	if err != nil || remaining {
		t.Fatal("a held revocation did not finish", remaining, err)
	}
	var revoked, providerRoles, directoryTeam, acks int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*)::int FROM organization.role_bindings WHERE tenant_id=$1 AND state='active')+(SELECT count(*)::int FROM organization.team_role_bindings WHERE tenant_id=$1 AND state='active')+(SELECT count(*)::int FROM organization.custom_roles WHERE tenant_id=$1 AND state='active')+(SELECT count(*)::int FROM organization.directory_membership_grants WHERE tenant_id=$1 AND active),
 (SELECT count(*)::int FROM organization.provider_role_grants WHERE tenant_id=$1 AND cardinality(role_ids)>0),
 (SELECT count(*)::int FROM organization.directory_team_role_grants WHERE tenant_id=$1),
 (SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND consumer_id='authorization')`, d.tenant).Scan(&revoked, &providerRoles, &directoryTeam, &acks); err != nil {
		t.Fatal(err)
	}
	if revoked != 0 || providerRoles != 1 || directoryTeam != 1 || acks != 0 {
		t.Fatal("a hold did not keep the erasable grants or the consumer acknowledged", revoked, providerRoles, directoryTeam, acks)
	}
	// The surviving grants confer nothing: the archived organization refuses
	// each grant path's permission check.
	for name, check := range grantPermissionChecks(t, f) {
		if decision, err := check(d.tenant); err == nil || decision.Outcome == authorization.Allow {
			t.Fatal("a surviving grant still decides for the archived organization", name, decision.Outcome, err)
		}
	}
	if hold == "held" {
		if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeArchivedHeld {
			t.Fatal("a held deletion did not close archived-held", got.Status, err)
		}
	}
}

// grantPermissionChecks returns one document.read check per grant path the
// authorization consumer keeps under a hold: provider role grants alone, and
// directory team role grants alone, each through the organization service's
// own permission decision for the member.
func grantPermissionChecks(t *testing.T, f *ownerFixture) map[string]func(tenant string) (authorization.Decision, error) {
	t.Helper()
	plain, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	provider, err := organizationpg.NewRepositoryWithProviderRoleGrants(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	directory, err := plain.WithDirectoryTeamRoles(func(_ context.Context, claims []organizationpg.DirectoryTeamRoleSource) ([]bool, error) {
		current := make([]bool, len(claims))
		for i := range current {
			current[i] = true
		}
		return current, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]func(string) (authorization.Decision, error){}
	for name, repository := range map[string]*organizationpg.Repository{"provider": provider, "directory": directory} {
		service, err := organization.NewService(f.sessions, repository, fixturePolicy{}, f.configuration.Core)
		if err != nil {
			t.Fatal(err)
		}
		checks[name] = func(tenant string) (authorization.Decision, error) {
			var version uint64
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::bigint FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, tenant, string(metadataOrganization)).Scan(&version); err != nil {
				t.Fatal(err)
			}
			return service.CheckPermission(f.ctx, organization.PermissionCheckRequest{Authentication: f.auth(tenant, "member"), OrganizationID: metadataOrganization, OrganizationVersion: version,
				Action: "document.read", ResourceType: "document", ResourceID: "one", CorrelationID: "deletion-grant-permission"})
		}
	}
	return checks
}

func TestDeletionAdmissionKeepsItsCommandBinding(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	var raw []byte
	var command string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT b.binding,c.command_id FROM organization.deletion_admission_bindings b JOIN organization.deletion_cascades c USING(tenant_id,cascade_id) WHERE b.tenant_id=$1 AND b.cascade_id=$2 AND b.generation=$3::numeric`, d.tenant, string(cascade.CascadeID), cascade.Generation).Scan(&raw, &command); err != nil {
		t.Fatal("the admission binding was not kept", err)
	}
	binding, err := organizationpg.DecodeAdmissionBinding(raw, identity.TenantID(d.tenant), metadataOrganization, identity.CommandID(command))
	if err != nil || binding.ActorID != identity.ActorID(transferUser("owner")) || binding.OperationID != organization.Delete.Descriptor().OperationID {
		t.Fatal("the kept binding is not the admission's", binding.ActorID, binding.OperationID, err)
	}
	if _, err := organizationpg.DecodeAdmissionBinding(raw, identity.TenantID(d.tenant), "another-organization", identity.CommandID(command)); err == nil {
		t.Fatal("a kept binding decoded for another organization")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.deletion_admission_bindings SET binding=binding WHERE tenant_id=$1`, d.tenant); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatal("a kept admission binding was changed", err)
	}
}

// deletionAuditPort is a stand-in audit consumer: it records what the
// closure proved and seals an applied acknowledgement, or refuses.
type deletionAuditPort struct {
	refuse bool
	key    identity.LifecycleAcknowledgementEvidenceKey
	calls  []organizationpg.DeletionAuditInput
}

// sealingKey is audit's own key unless the port stands in for a consumer
// sealing with another key.
func (p *deletionAuditPort) sealingKey() identity.LifecycleAcknowledgementEvidenceKey {
	if p.key != (identity.LifecycleAcknowledgementEvidenceKey{}) {
		return p.key
	}
	return consumerEvidenceKey("audit")
}

func (p *deletionAuditPort) acknowledge(ctx context.Context, w kernel.Work, _ kernel.FeatureExecutionContributor, _ identity.Command, in organizationpg.DeletionAuditInput) (identity.LifecycleAcknowledgementV1, error) {
	p.calls = append(p.calls, in)
	if p.refuse {
		return identity.LifecycleAcknowledgementV1{}, identity.UnavailableError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.LifecycleAcknowledgementV1{}, err
	}
	return identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(in.CascadeID), Generation: in.Generation, ConsumerID: "audit", ContractVersion: in.ContractVersion,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: in.EventID, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1,
		Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro()}, p.sealingKey())
}

func TestDeletionClosureAppliesTheAuditConsumerInItsWork(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	port := &deletionAuditPort{refuse: true}
	s, err := organizationpg.NewDeletionClosureService(slugNativeOperationService(t, f.service), organizationpg.DeletionClosureConfig{ActorID: deletionReconciler, Authorization: deletionClosePolicy{allow: true}, Audit: port.acknowledge, ConsumerKeys: deletionConsumerKeys()})
	if err != nil {
		t.Fatal(err)
	}
	state := func() (org string, closures, audits int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT state FROM organization.organizations WHERE tenant_id=$1),(SELECT count(*)::int FROM organization.deletion_closures WHERE tenant_id=$1),(SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND consumer_id='audit')`, d.tenant).Scan(&org, &closures, &audits); err != nil {
			t.Fatal(err)
		}
		return
	}
	d.acknowledgeAll(t, s, cascade, "audit")
	// A refused receipt aborts the closure: nothing is half-closed.
	if _, err := d.close(t, s, cascade); err == nil {
		t.Fatal("a refused audit receipt closed the deletion")
	}
	if org, closures, audits := state(); org != "archived" || closures != 0 || audits != 0 || len(port.calls) != 1 {
		t.Fatal("a refused audit receipt changed the deletion", org, closures, audits, len(port.calls))
	}
	var event, command string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT encode(o.canonical_sha256,'hex'),d.command_id FROM organization.deletion_cascades d JOIN public.identity_outbox_bindings o ON o.tenant_id=d.tenant_id AND o.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND o.event_index=0 WHERE d.tenant_id=$1`, d.tenant).Scan(&event, &command); err != nil {
		t.Fatal(err)
	}
	in := port.calls[0]
	if in.OrganizationID != metadataOrganization || in.CascadeID != cascade.CascadeID || in.Generation != cascade.Generation || in.EventID != event || in.ContractVersion != 1 ||
		in.Admission.CommandID != identity.CommandID(command) || in.Admission.ActorID != identity.ActorID(transferUser("owner")) {
		t.Fatal("the closure handed audit the wrong cascade facts", in)
	}
	port.refuse = false
	got, err := d.close(t, s, cascade)
	if err != nil || got.Status != organization.CascadeDeleted {
		t.Fatal("the closure did not apply audit and delete", got.Status, err)
	}
	if org, closures, audits := state(); org != "deleted" || closures != 1 || audits != 1 {
		t.Fatal("the audit acknowledgement did not commit with the closure", org, closures, audits)
	}
	// Closing again reports the closure and asks audit nothing.
	if again, err := d.close(t, s, cascade); err != nil || again.Status != organization.CascadeDeleted || len(port.calls) != 2 {
		t.Fatal("a repeated close re-ran audit", again.Status, err, len(port.calls))
	}
}

func TestDeletionClosureAuditWaitsForTheOtherConsumersAndSkipsAHold(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	port := &deletionAuditPort{}
	s, err := organizationpg.NewDeletionClosureService(slugNativeOperationService(t, f.service), organizationpg.DeletionClosureConfig{ActorID: deletionReconciler, Authorization: deletionClosePolicy{allow: true}, Audit: port.acknowledge, ConsumerKeys: deletionConsumerKeys()})
	if err != nil {
		t.Fatal(err)
	}
	for _, consumer := range organization.OrganizationDeletionConsumers() {
		if consumer == "audit" || consumer == "organization" || slices.Contains(f.uninstalled, consumer) {
			continue
		}
		if err := d.acknowledge(t, s, cascade, consumer, identity.LifecycleAcknowledgementApplied, 7); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending || len(port.calls) != 0 {
		t.Fatal("audit ran while another consumer was pending", got.Status, err, len(port.calls))
	}
	holds := organizationHoldNativeOwner(t, f, true)
	if _, err := holds.Change(f.ctx, organizationHoldRequest(t, f.auth(d.tenant, organizationHoldPrivacyAdmin), readOrganizationHold(t, f, holds).Record, organization.OrganizationHoldPlace, "audit-place"), "127.0.0.1"); err != nil {
		t.Fatal("place the hold", err)
	}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeArchivedHeld || len(port.calls) != 0 {
		t.Fatal("a held closure ran audit", got.Status, err, len(port.calls))
	}
}

// Audit is always frozen in the manifest: without a composed audit check an
// unheld deletion never closes, however every other consumer settled.
func TestDeletionClosureWithoutAnAuditCheckStaysPending(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	d.acknowledgeAll(t, s, cascade, "audit")
	for range 2 {
		if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeletionPending {
			t.Fatal("a deletion closed without its audit receipt", got.Status, err)
		}
	}
	if state, _, _, _, _ := d.organizationRow(t); state != "archived" {
		t.Fatal("a pending deletion changed the organization", state)
	}
}

// A deletion admitted before the binding table existed has no kept binding:
// it cannot prove its audit, so its closure fails unavailable and the
// deletion stays pending, audit never asked.
func TestDeletionClosureOfAnAdmissionWithoutAKeptBindingStaysPending(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	for _, statement := range []string{
		`ALTER TABLE organization.deletion_admission_bindings DISABLE TRIGGER organization_deletion_admission_binding_guard`,
		`DELETE FROM organization.deletion_admission_bindings WHERE tenant_id=$1`,
		`ALTER TABLE organization.deletion_admission_bindings ENABLE TRIGGER organization_deletion_admission_binding_guard`,
	} {
		var args []any
		if strings.Contains(statement, "$1") {
			args = []any{d.tenant}
		}
		if _, err := f.pool.Raw().Exec(f.ctx, statement, args...); err != nil {
			t.Fatal("remove the kept binding", err)
		}
	}
	port := &deletionAuditPort{}
	s, err := organizationpg.NewDeletionClosureService(slugNativeOperationService(t, f.service), organizationpg.DeletionClosureConfig{ActorID: deletionReconciler, Authorization: deletionClosePolicy{allow: true}, Audit: port.acknowledge, ConsumerKeys: deletionConsumerKeys()})
	if err != nil {
		t.Fatal(err)
	}
	d.acknowledgeAll(t, s, cascade, "audit")
	if _, err := d.close(t, s, cascade); !errors.Is(err, organization.ErrUnavailable) || len(port.calls) != 0 {
		t.Fatal("an admission without its binding did not stay unavailable", err, len(port.calls))
	}
	if state, _, _, _, _ := d.organizationRow(t); state != "archived" {
		t.Fatal("a pending deletion changed the organization", state)
	}
}

func deletionProjection(t *testing.T, f *ownerFixture, tenant string, org organization.ID, store *providerRoleProjectionFenceStore) *organizationpg.Repository {
	t.Helper()
	keys, err := keyring.New(map[string][]byte{"deletion-projection": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := organizationpg.NewRepositoryWithProviderRoleProjection(f.pool, organizationpg.Config{MaximumDuration: time.Second}, organizationpg.ProviderRoleProjectionConfig{
		TenantID: identity.TenantID(tenant), OrganizationID: org, Store: store, Envelope: crypto, KeyReference: "deletion-projection",
	})
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

func TestDeletionClosureAuthorizationCacheAdvancesTheDeletedOrganizationsProjection(t *testing.T) {
	f := deletionAdmissionFixture(t)
	installDeletionGrantTables(t, f)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	acknowledge := func(repo *organizationpg.Repository) error {
		return s.AcknowledgeAuthorizationCache(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("authorization/valkey"), repo)
	}
	row := func() (status, checkpoint string, rows int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT coalesce(max(status),''),coalesce(max(checkpoint)::text,''),count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND consumer_id='authorization/valkey'`, d.tenant).Scan(&status, &checkpoint, &rows); err != nil {
			t.Fatal(err)
		}
		return
	}
	// Another consumer's key is forbidden before the projection advances.
	untouched := &providerRoleProjectionFenceStore{advance: func(context.Context, uint64) (uint64, error) {
		t.Fatal("a foreign key advanced the projection")
		return 0, nil
	}}
	if err := s.AcknowledgeAuthorizationCache(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("authorization"), deletionProjection(t, f, d.tenant, metadataOrganization, untouched)); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("a foreign key was not forbidden for the cache consumer", err)
	}
	failing := &providerRoleProjectionFenceStore{advance: func(context.Context, uint64) (uint64, error) { return 0, errors.New("transport down") }}
	if err := acknowledge(deletionProjection(t, f, d.tenant, metadataOrganization, failing)); err == nil {
		t.Fatal("a failed projection advance acknowledged")
	}
	if _, _, rows := row(); rows != 0 {
		t.Fatal("a failed projection advance left an acknowledgement", rows)
	}
	store := &providerRoleProjectionFenceStore{advance: func(_ context.Context, epoch uint64) (uint64, error) { return epoch, nil }}
	// A version that moves between the advance and the acknowledgement (as a
	// waiver does) refuses the stale checkpoint; a fresh advance then holds.
	moving := &providerRoleProjectionFenceStore{advance: func(_ context.Context, epoch uint64) (uint64, error) {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET version=version+1 WHERE tenant_id=$1 AND state='archived'`, d.tenant); err != nil {
			t.Fatal(err)
		}
		return epoch, nil
	}}
	if err := acknowledge(deletionProjection(t, f, d.tenant, metadataOrganization, moving)); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a checkpoint below the moved version was acknowledged", err)
	}
	if _, _, rows := row(); rows != 0 {
		t.Fatal("a refused stale checkpoint left a row", rows)
	}
	if err := acknowledge(deletionProjection(t, f, d.tenant, metadataOrganization, store)); err != nil {
		t.Fatal("the deleted organization's projection was not advanced", err)
	}
	_, _, _, version, _ := d.organizationRow(t)
	status, checkpoint, rows := row()
	if len(store.epochs) != 1 || strconv.FormatUint(store.epochs[0], 10) != version || status != "applied" || checkpoint != version || rows != 1 || store.reads+store.writes != 0 {
		t.Fatal("the projection did not advance to the archived version and acknowledge it", store.epochs, version, status, checkpoint, rows)
	}
	if err := acknowledge(deletionProjection(t, f, d.tenant, metadataOrganization, store)); err != nil {
		t.Fatal(err)
	}
	if _, _, rows := row(); rows != 1 {
		t.Fatal("a repeated cache acknowledgement added a row", rows)
	}
	d.acknowledgeAll(t, s, cascade, "authorization/valkey")
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeleted {
		t.Fatal("closure after the cache acknowledgement failed", got.Status, err)
	}
	if err := acknowledge(deletionProjection(t, f, d.tenant, metadataOrganization, store)); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("the deletion path advanced a closed deletion", err)
	}
}

func TestDeletionClosureAuthorizationCacheOfAnotherOrganizationIsNotApplicable(t *testing.T) {
	f := deletionAdmissionFixture(t)
	installDeletionGrantTables(t, f)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	store := &providerRoleProjectionFenceStore{advance: func(_ context.Context, epoch uint64) (uint64, error) { return epoch, nil }}
	if err := s.AcknowledgeAuthorizationCache(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("authorization/valkey"), deletionProjection(t, f, d.tenant, "another-organization", store)); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT status FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND consumer_id='authorization/valkey'`, d.tenant).Scan(&status); err != nil || status != "not-applicable" || len(store.epochs) != 0 {
		t.Fatal("another organization's projection was not reported not applicable", status, len(store.epochs), err)
	}
}

// TestDeletionClosureRefusesAnAcknowledgementSealedWithAnotherConsumersKey
// proves an acknowledgement is recorded only under its own consumer's key:
// one sealed by another consumer's key, or by a key no consumer holds, is
// forbidden and leaves no row.
func TestDeletionClosureRefusesAnAcknowledgementSealedWithAnotherConsumersKey(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	s := deletionClosureService(t, f, true)
	stranger, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{7})
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]identity.LifecycleAcknowledgementEvidenceKey{"another consumer's key": consumerEvidenceKey("organization"), "a key no consumer holds": stranger, "its key at another version": consumerKeyAtVersion(t, "sso", 2)} {
		ack, err := identity.SealLifecycleAcknowledgementV1(d.acknowledgementSpec(t, s, cascade, "sso", identity.LifecycleAcknowledgementApplied, 7), key)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = s.Acknowledge(f.ctx, tx, identity.TenantID(d.tenant), metadataOrganization, ack)
		_ = tx.Rollback(f.ctx)
		if !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("an acknowledgement sealed with "+name+" was not forbidden", err)
		}
	}
	if err := s.AcknowledgeOrganization(f.ctx, identity.TenantID(d.tenant), metadataOrganization, cascade.CascadeID, cascade.Generation, consumerEvidenceKey("authorization")); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("the organization acknowledged with the authorization consumer's key", err)
	}
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1`, d.tenant).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("a foreign-key acknowledgement left a row", rows, err)
	}
	if err := d.acknowledge(t, s, cascade, "sso", identity.LifecycleAcknowledgementApplied, 7); err != nil {
		t.Fatal("the consumer's own key was refused", err)
	}
}

// TestDeletionClosureRefusesAnAuditAcknowledgementSealedWithAnotherKey proves
// the in-Work audit acknowledgement verifies under audit's own keys: one
// sealed by another consumer's key aborts the closure.
func TestDeletionClosureRefusesAnAuditAcknowledgementSealedWithAnotherKey(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	port := &deletionAuditPort{key: consumerEvidenceKey("organization")}
	s, err := organizationpg.NewDeletionClosureService(slugNativeOperationService(t, f.service), organizationpg.DeletionClosureConfig{ActorID: deletionReconciler, Authorization: deletionClosePolicy{allow: true}, Audit: port.acknowledge, ConsumerKeys: deletionConsumerKeys()})
	if err != nil {
		t.Fatal(err)
	}
	d.acknowledgeAll(t, s, cascade, "audit")
	if _, err := d.close(t, s, cascade); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("an audit acknowledgement under another consumer's key was not forbidden", err)
	}
	var state string
	var closures, audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT state FROM organization.organizations WHERE tenant_id=$1),(SELECT count(*)::int FROM organization.deletion_closures WHERE tenant_id=$1),(SELECT count(*)::int FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND consumer_id='audit')`, d.tenant).Scan(&state, &closures, &audits); err != nil || state != "archived" || closures != 0 || audits != 0 {
		t.Fatal("a foreign-key audit acknowledgement changed the deletion", state, closures, audits, err)
	}
	port.key = identity.LifecycleAcknowledgementEvidenceKey{}
	if got, err := d.close(t, s, cascade); err != nil || got.Status != organization.CascadeDeleted {
		t.Fatal("audit's own key did not close the deletion", got.Status, err)
	}
}

// TestDeletionClosureRequiresEachConsumersOwnKeys refuses a reconciler
// without consumer keys, with an empty or zero key, a key two consumers
// share, a key repeated within one consumer, too many keys, or an audit
// port without audit's keys.
func TestDeletionClosureRequiresEachConsumersOwnKeys(t *testing.T) {
	f := deletionAdmissionFixture(t)
	operations := slugNativeOperationService(t, f.service)
	port := &deletionAuditPort{}
	for name, keys := range map[string]func(map[string][]identity.LifecycleAcknowledgementEvidenceKey){
		"no keys":       func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) { clear(k) },
		"an empty list": func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) { k["sso"] = nil },
		"a zero key": func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) {
			k["sso"] = []identity.LifecycleAcknowledgementEvidenceKey{{}}
		},
		"a shared key": func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) {
			k["sso"] = []identity.LifecycleAcknowledgementEvidenceKey{consumerEvidenceKey("scim")}
		},
		"a repeated key": func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) {
			k["sso"] = append(k["sso"], k["sso"][0])
		},
		"an invalid consumer": func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) {
			k[""] = []identity.LifecycleAcknowledgementEvidenceKey{consumerEvidenceKey("")}
		},
		"too many keys": func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) {
			for version := uint32(2); version <= 65; version++ {
				key, err := identity.NewLifecycleAcknowledgementEvidenceKey(version, [32]byte{byte(version)})
				if err != nil {
					t.Fatal(err)
				}
				k["sso"] = append(k["sso"], key)
			}
		},
		"audit port without audit's keys": func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) { delete(k, "audit") },
		"another consumer's material at another version": func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) {
			k["sso"] = []identity.LifecycleAcknowledgementEvidenceKey{consumerKeyAtVersion(t, "scim", 2)}
		},
		"its own material at two versions": func(k map[string][]identity.LifecycleAcknowledgementEvidenceKey) {
			k["sso"] = append(k["sso"], consumerKeyAtVersion(t, "sso", 2))
		},
	} {
		selected := deletionConsumerKeys()
		keys(selected)
		if _, err := organizationpg.NewDeletionClosureService(operations, organizationpg.DeletionClosureConfig{ActorID: deletionReconciler, Authorization: deletionClosePolicy{allow: true}, Audit: port.acknowledge, ConsumerKeys: selected}); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("a reconciler was built with "+name, err)
		}
	}
	// The service keeps its own copy: changing the caller's map afterwards
	// does not change whose key verifies.
	selected := deletionConsumerKeys()
	s, err := organizationpg.NewDeletionClosureService(operations, organizationpg.DeletionClosureConfig{ActorID: deletionReconciler, Authorization: deletionClosePolicy{allow: true}, ConsumerKeys: selected})
	if err != nil {
		t.Fatal(err)
	}
	selected["sso"][0] = consumerEvidenceKey("organization")
	d, cascade := admittedDeletion(t, f, nil)
	if err := d.acknowledge(t, s, cascade, "sso", identity.LifecycleAcknowledgementApplied, 7); err != nil {
		t.Fatal("the caller's later change altered the reconciler's keys", err)
	}
}
