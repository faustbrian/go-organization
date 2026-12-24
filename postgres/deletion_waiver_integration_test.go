//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// deletionWaiverPolicy allows the privacy administrator its legal-hold read
// (recovery admission) and, when waive is set, organization.deletion-waiver.
type deletionWaiverPolicy struct {
	tenant, actor string
	waive         bool
}

func (p deletionWaiverPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if c.Request.Resource.Type == organization.DeletionWaiverResource {
		phase, _ := c.Request.Resource.Attributes["organization.deletion.waiver-phase"].String()
		waiverPhases = append(waiverPhases, phase)
	}
	if string(c.Request.Tenant) == p.tenant && string(c.Request.Subject.ID) == p.actor && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Action == authorization.Action(organization.Update) &&
		(c.Request.Resource.Type == "organization.legal-hold" || p.waive && c.Request.Resource.Type == organization.DeletionWaiverResource) {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: authorization.Revision(1)}, nil
}

// waiverPhases records the phase attribute of every waiver decision.
var waiverPhases []string

func deletionWaiverOwner(t *testing.T, f *ownerFixture, waive bool) *organizationpg.DeletionWaiverService {
	t.Helper()
	tenant, actor := transferTenants["org-test-basic"], transferUser(organizationHoldPrivacyAdmin)
	s, err := organizationpg.NewDeletionWaiverService(slugNativeOperationService(t, f.service), organization.OrganizationHoldConfig{Profile: organization.OrganizationHoldProfile{Version: 1, TenantID: identity.TenantID(tenant), ActorID: identity.UserID(actor), AuthorityID: "selected-legal-operator", PolicyVersion: 1}, Authorization: deletionWaiverPolicy{tenant: tenant, actor: actor, waive: waive}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// latestAcknowledgement returns the digest of the consumer's newest sealed
// acknowledgement.
func (d deletionCase) latestAcknowledgement(t *testing.T, cascade organization.LifecycleCascadeResult, consumer string) [32]byte {
	t.Helper()
	var raw []byte
	if err := d.f.pool.Raw().QueryRow(d.f.ctx, `SELECT digest FROM organization.deletion_acknowledgements WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id=$3 ORDER BY occurred_at DESC LIMIT 1`, d.tenant, string(cascade.CascadeID), consumer).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var out [32]byte
	copy(out[:], raw)
	return out
}

func (d deletionCase) waiveAs(t *testing.T, s *organizationpg.DeletionWaiverService, user string, cascade organization.LifecycleCascadeResult, consumer string, digest [32]byte, label string) (organization.StoreResult, error) {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("deletion-waiver-" + label))
	if err != nil {
		t.Fatal(err)
	}
	return s.Waive(d.f.ctx, organizationpg.DeletionWaiverOperationRequest{Authentication: d.f.auth(d.tenant, user), IdempotencyKey: key, OrganizationID: metadataOrganization, CascadeID: cascade.CascadeID, Generation: cascade.Generation, ConsumerID: consumer, AcknowledgementDigest: digest, Purpose: "external-delete-unsupported", CorrelationID: "deletion-waiver"}, "127.0.0.1")
}

// Only the configured privacy administrator, with the waiver statement, can
// waive; only an external consumer's unsupported external delete qualifies;
// the waiver is audited once with its consumer and purpose, replays, and lets
// the closure complete locally with the external limitation.
func TestDeletionWaiverIsThePrivacyAdministratorsAuditedDecision(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	closer := deletionClosureService(t, f, true)
	d.acknowledgeAll(t, closer, cascade, "scim")
	if err := d.acknowledge(t, closer, cascade, "scim", identity.LifecycleAcknowledgementLimited, 0); err != nil {
		t.Fatal(err)
	}
	limited := d.latestAcknowledgement(t, cascade, "scim")
	waivers := deletionWaiverOwner(t, f, true)
	// The organization's own owner is not the privacy administrator.
	if _, err := d.waiveAs(t, waivers, "owner", cascade, "scim", limited, "owner"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("an organization owner waived a consumer", err)
	}
	// The privacy administrator without the waiver statement is refused.
	if _, err := d.waiveAs(t, deletionWaiverOwner(t, f, false), organizationHoldPrivacyAdmin, cascade, "scim", limited, "no-statement"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("a waiver without the privacy-administrator statement was recorded", err)
	}
	// A local-authority consumer can never be waived, even when limited.
	if err := d.acknowledge(t, closer, cascade, "audit", identity.LifecycleAcknowledgementLimited, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := d.waiveAs(t, waivers, organizationHoldPrivacyAdmin, cascade, "audit", d.latestAcknowledgement(t, cascade, "audit"), "local"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("a local-authority consumer was waived", err)
	}
	if err := d.acknowledge(t, closer, cascade, "audit", identity.LifecycleAcknowledgementApplied, 7); err != nil {
		t.Fatal(err)
	}
	// A stale digest is a conflict, not a waiver of the newest outcome.
	stale := limited
	stale[0] ^= 1
	if _, err := d.waiveAs(t, waivers, organizationHoldPrivacyAdmin, cascade, "scim", stale, "stale"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a waiver of another acknowledgement was recorded", err)
	}
	var recorded int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_waivers WHERE tenant_id=$1`, d.tenant).Scan(&recorded); err != nil || recorded != 0 {
		t.Fatal("a refused waiver was recorded", recorded, err)
	}
	got, err := d.waiveAs(t, waivers, organizationHoldPrivacyAdmin, cascade, "scim", limited, "external")
	if err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the privacy administrator did not waive the external limitation", err)
	}
	again, err := d.waiveAs(t, waivers, organizationHoldPrivacyAdmin, cascade, "scim", limited, "external")
	if err != nil || again.Receipt.Binding.CommandID != got.Receipt.Binding.CommandID {
		t.Fatal("the waiver did not replay its original outcome", err)
	}
	var audits int
	var consumer, purpose, actor string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*),coalesce(min(convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,deletion.waiver_consumer}'),''),coalesce(min(convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,deletion.waiver_purpose}'),''),coalesce(min(convert_from(r.canonical_record,'UTF8')::jsonb #>> '{actor,id}'),'')
 FROM audit.records r
 WHERE convert_from(r.canonical_record,'UTF8')::jsonb #>> '{context,tenant_id}'=$1 AND convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,command.id}'=$2 AND r.outcome=$3`, d.tenant, string(got.Receipt.Binding.CommandID), int16(audit.OutcomeSucceeded)).Scan(&audits, &consumer, &purpose, &actor); err != nil {
		t.Fatal("read the waiver audit", err)
	}
	if audits != 1 || consumer != "scim" || purpose != "external-delete-unsupported" || actor != transferUser(organizationHoldPrivacyAdmin) {
		t.Fatal("the waiver was not audited once with its consumer, purpose and actor", audits, consumer, purpose, actor)
	}
	closed, err := d.close(t, closer, cascade)
	if err != nil || closed.Status != organization.CascadeCompletedLocalWithExternalLimitation {
		t.Fatal("the waived deletion did not complete locally", closed.Status, err)
	}
	// After closure no further waiver is admitted.
	// A same-key retry of the waiver committed before closure still returns
	// its stored receipt from the tombstone.
	replayed, err := d.waiveAs(t, waivers, organizationHoldPrivacyAdmin, cascade, "scim", limited, "external")
	if err != nil || replayed.Receipt.Binding.CommandID != got.Receipt.Binding.CommandID || replayed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the committed waiver did not replay after closure", err)
	}
	// A new waiver after closure is the conflict the waiver contract names.
	if _, err := d.waiveAs(t, waivers, organizationHoldPrivacyAdmin, cascade, "scim", limited, "after-close"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a waiver after closure was not a conflict", err)
	}
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_waivers WHERE tenant_id=$1`, d.tenant).Scan(&recorded); err != nil || recorded != 1 {
		t.Fatal("a refused waiver after closure was recorded", recorded, err)
	}
}

// Admission without an organization read widens nothing: a foreign tenant's
// principal, a foreign organization and a recovery decision are each refused
// or told apart before anything is recorded.
func TestDeletionWaiverAdmissionDoesNotWidenAuthority(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d, cascade := admittedDeletion(t, f, nil)
	closer := deletionClosureService(t, f, true)
	d.acknowledgeAll(t, closer, cascade, "scim")
	if err := d.acknowledge(t, closer, cascade, "scim", identity.LifecycleAcknowledgementLimited, 0); err != nil {
		t.Fatal(err)
	}
	limited := d.latestAcknowledgement(t, cascade, "scim")
	waivers := deletionWaiverOwner(t, f, true)
	key, err := identity.NewIdempotencyKey([]byte("deletion-waiver-foreign"))
	if err != nil {
		t.Fatal(err)
	}
	base := organizationpg.DeletionWaiverOperationRequest{IdempotencyKey: key, OrganizationID: metadataOrganization, CascadeID: cascade.CascadeID, Generation: cascade.Generation, ConsumerID: "scim", AcknowledgementDigest: limited, Purpose: "external-delete-unsupported", CorrelationID: "deletion-waiver"}
	foreignTenant := base
	foreignTenant.Authentication = d.f.auth(transferTenants["org-test-race"], organizationHoldPrivacyAdmin)
	if _, err := waivers.Waive(f.ctx, foreignTenant, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("a foreign tenant's principal was admitted", err)
	}
	foreignOrganization := base
	foreignOrganization.Authentication = d.f.auth(d.tenant, organizationHoldPrivacyAdmin)
	foreignOrganization.OrganizationID = "foreign-organization"
	if _, err := waivers.Waive(f.ctx, foreignOrganization, "127.0.0.1"); err == nil {
		t.Fatal("a waiver of a foreign organization was admitted")
	}
	var recorded int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_waivers`).Scan(&recorded); err != nil || recorded != 0 {
		t.Fatal("a refused waiver was recorded", recorded, err)
	}
	waiverPhases = nil
	got, err := d.waiveAs(t, waivers, organizationHoldPrivacyAdmin, cascade, "scim", limited, "phases")
	if err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the waiver failed", err)
	}
	if _, err := d.waiveAs(t, waivers, organizationHoldPrivacyAdmin, cascade, "scim", limited, "phases"); err != nil {
		t.Fatal("the replay failed", err)
	}
	waived, recovered := 0, 0
	for _, phase := range waiverPhases {
		switch phase {
		case "waive":
			waived++
		case "recover":
			recovered++
		default:
			t.Fatal("a waiver decision carried no phase", phase)
		}
	}
	if waived == 0 || recovered == 0 {
		t.Fatal("waiver and recovery decisions were not told apart", waived, recovered)
	}
}
