//go:build integration

package postgres_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func (d deletionCase) indexed(t *testing.T) (int, []byte) {
	t.Helper()
	var n int
	var digest []byte
	if err := d.f.pool.Raw().QueryRow(d.f.ctx, `SELECT count(*)::int,max(plan_digest) FROM organization.deletion_plans WHERE tenant_id=$1 AND organization_id=$2`, d.tenant, string(metadataOrganization)).Scan(&n, &digest); err != nil {
		t.Fatal(err)
	}
	return n, digest
}

func (d deletionCase) admitWith(t *testing.T, service *organizationpg.DeletionPlanService, label string, mutate func(*organizationpg.DeletionAdmissionRequest)) (organization.StoreResult, error) {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("deletion-admit-" + label))
	if err != nil {
		t.Fatal(err)
	}
	r := organizationpg.DeletionAdmissionRequest{Authentication: d.f.auth(d.tenant, "owner"), IdempotencyKey: key, Key: d.retain.Key, OrganizationVersion: d.retain.OrganizationVersion, PlanDigest: d.digest, Proof: issueLifecycleProof(t, d.f.ctx, d.f.proofOwner, d.f.auth(d.tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete), Reason: "maintenance", CorrelationID: "deletion-admit"}
	mutate(&r)
	return service.Admit(d.f.ctx, r, "127.0.0.1")
}

// driftedDeletionPlanService selects the same manifest version with one
// consumer contract raised, so a retained plan no longer rebuilds to its digest.
func driftedDeletionPlanService(t *testing.T, f *ownerFixture) *organizationpg.DeletionPlanService {
	t.Helper()
	primary, err := passwordpg.NewActionPrimarySource(f.proofOwner, passwordpg.ActionPrimaryConfig{Action: string(organization.Delete), Audience: transferAudience, MaximumAge: 15 * time.Minute, Transport: session.CredentialBearer})
	if err != nil {
		t.Fatal(err)
	}
	profile := organization.DeletionPreparationConfig{Version: 1, ProofAudience: transferAudience, ConsumerManifestVersion: "native-plan-v1"}
	for i, consumer := range organization.OrganizationDeletionConsumers() {
		profile.Consumers = append(profile.Consumers, organization.DeletionConsumerContract{ID: consumer, Version: uint64(1 + min(i, 1))})
	}
	s, err := organizationpg.NewDeletionPlanService(slugNativeOperationService(t, f.service), organizationpg.DeletionPlanConfig{Profile: profile, Primary: primary})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDeletionPlanIndexRecordsAnAcknowledgedPlanOnceAndRefusesChange(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	n, digest := d.indexed(t)
	if n != 1 || string(digest) != string(d.digest[:]) {
		t.Fatal("Retain did not index exactly its acknowledged plan", n)
	}
	if _, err := d.service.Retain(f.ctx, d.retain); err != nil {
		t.Fatal("a Retain retry failed", err)
	}
	if n, _ = d.indexed(t); n != 1 {
		t.Fatal("a Retain retry indexed the plan again", n)
	}
	for _, statement := range []string{
		`UPDATE organization.deletion_plans SET organization_version=organization_version+1 WHERE tenant_id=$1`,
		`DELETE FROM organization.deletion_plans WHERE tenant_id=$1`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, d.tenant); err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Fatal("the deletion plan index accepted a change", statement, err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `TRUNCATE organization.deletion_plans`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatal("the deletion plan index accepted TRUNCATE", err)
	}
	if n, _ = d.indexed(t); n != 1 {
		t.Fatal("a refused change altered the index", n)
	}
}

func TestDeletionPlanIndexRetainRetryIndexesAfterALostWrite(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	// Simulate a crash between the acknowledged mapping and the index write.
	if _, err := f.pool.Raw().Exec(f.ctx, `BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM organization.deletion_plans; COMMIT`); err != nil {
		t.Fatal("drop the index row", err)
	}
	if _, err := d.admit(t, "unindexed"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("an unindexed plan was admitted", err)
	}
	if _, err := d.service.Retain(f.ctx, d.retain); err != nil {
		t.Fatal("the Retain retry failed", err)
	}
	if n, digest := d.indexed(t); n != 1 || string(digest) != string(d.digest[:]) {
		t.Fatal("the Retain retry did not index the saved plan", n)
	}
	if _, err := d.admit(t, "reindexed"); err != nil {
		t.Fatal("the reindexed plan was not admitted", err)
	}
}

func TestDeletionAdmissionRefusesAStaleOrUnknownPlan(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	service := nativeDeletionPlanService(t, f)
	if _, err := d.admitWith(t, service, "wrong-digest", func(r *organizationpg.DeletionAdmissionRequest) { r.PlanDigest[0] ^= 0xff }); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a plan cited with another digest was admitted", err)
	}
	other, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.admitWith(t, service, "unknown-key", func(r *organizationpg.DeletionAdmissionRequest) { r.Key.CascadeID = other }); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("an unknown plan key was admitted", err)
	}
	if _, err := d.admitWith(t, service, "other-generation", func(r *organizationpg.DeletionAdmissionRequest) { r.Key.Generation = 2 }); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("another plan generation was admitted", err)
	}
	if _, err := d.admitWith(t, driftedDeletionPlanService(t, f), "drifted-profile", func(*organizationpg.DeletionAdmissionRequest) {}); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a plan retained under another consumer manifest was admitted", err)
	}
	if d.cascades(t) != 0 {
		t.Fatal("a refused plan wrote a cascade")
	}
	if _, err := d.admitWith(t, service, "exact", func(*organizationpg.DeletionAdmissionRequest) {}); err != nil {
		t.Fatal("the exact cited plan was not admitted after the refusals", err)
	}
	if d.cascades(t) != 1 {
		t.Fatal("the exact admission did not write one cascade")
	}
}
