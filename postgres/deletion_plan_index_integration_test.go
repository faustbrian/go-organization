//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"strconv"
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

func (d deletionCase) admitWith(t *testing.T, service *organizationpg.DeletionPlanService, label string, mutate func(*organizationpg.DeletionAdmissionRequest)) (organizationpg.DeletionAdmissionResult, error) {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("deletion-admit-" + label))
	if err != nil {
		t.Fatal(err)
	}
	r := organizationpg.DeletionAdmissionRequest{Authentication: d.f.auth(d.tenant, "owner"), IdempotencyKey: key, OrganizationID: d.retain.Key.OrganizationID, OrganizationVersion: d.retain.OrganizationVersion, PlanDigest: d.digest, Proof: issueLifecycleProof(t, d.f.ctx, d.f.proofOwner, d.f.auth(d.tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete), Reason: "maintenance", CorrelationID: "deletion-admit"}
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
	s, err := organizationpg.NewDeletionPlanService(f.ctx, slugNativeOperationService(t, f.service), organizationpg.DeletionPlanConfig{Profile: profile, Primary: primary})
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
	if _, err := d.admit(t, "unindexed"); !errors.Is(err, organization.ErrConflict) {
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
	// A genuine plan digest for another cascade key of this organization and
	// version is not indexed: no plan is inferred from caller input.
	profile := nativeDeletionProfile()
	spec, err := (func() (organization.DeletionPlanSpec, error) {
		var archivedAt time.Time
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT archived_at FROM organization.deletion_plans WHERE tenant_id=$1`, d.tenant).Scan(&archivedAt); err != nil {
			return organization.DeletionPlanSpec{}, err
		}
		other, err := organization.NewCascadeID()
		key := d.retain.Key
		key.CascadeID = other
		return organization.DeletionPlanSpec{Key: key, OrganizationVersion: d.retain.OrganizationVersion, ProfileVersion: 1, ArchivedAt: archivedAt.UTC(), ConsumerManifestVersion: profile.ConsumerManifestVersion, Consumers: profile.Consumers}, err
	})()
	if err != nil {
		t.Fatal(err)
	}
	unindexed, err := organization.NewDeletionPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.admitWith(t, service, "unindexed-key", func(r *organizationpg.DeletionAdmissionRequest) { r.PlanDigest = unindexed.Digest() }); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a plan for an unindexed cascade key was admitted", err)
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

// replicaExec runs one statement with the index guards bypassed, as a test
// stand-in for a lost or tampered index write.
func (d deletionCase) replicaExec(t *testing.T, statement string, args ...any) {
	t.Helper()
	tx, err := d.f.pool.Raw().Begin(d.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(d.f.ctx)) }()
	if _, err = tx.Exec(d.f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(d.f.ctx, statement, args...); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(d.f.ctx); err != nil {
		t.Fatal(err)
	}
}

func nativeDeletionProfile() organization.DeletionPreparationConfig {
	profile := organization.DeletionPreparationConfig{Version: 1, ProofAudience: transferAudience, ConsumerManifestVersion: "native-plan-v1"}
	for _, consumer := range organization.OrganizationDeletionConsumers() {
		profile.Consumers = append(profile.Consumers, organization.DeletionConsumerContract{ID: consumer, Version: 1})
	}
	return profile
}

func TestDeletionAdmissionRequiresTheOrganizationsOwnArchiveTime(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, false, organization.OrganizationHoldInitializeUnheld)
	var archivedAt time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT archived_at FROM organization.deletion_plans WHERE tenant_id=$1`, d.tenant).Scan(&archivedAt); err != nil {
		t.Fatal(err)
	}
	// A consistent forgery: an archive time past the restoration window with
	// the digest of that forged plan, so only the organization row disagrees.
	profile := nativeDeletionProfile()
	forged, err := organization.NewDeletionPlan(organization.DeletionPlanSpec{Key: d.retain.Key, OrganizationVersion: d.retain.OrganizationVersion, ProfileVersion: 1, ArchivedAt: archivedAt.UTC().Add(-31 * 24 * time.Hour), ConsumerManifestVersion: profile.ConsumerManifestVersion, Consumers: profile.Consumers})
	if err != nil {
		t.Fatal(err)
	}
	digest := forged.Digest()
	spec, err := forged.Spec()
	if err != nil {
		t.Fatal(err)
	}
	d.replicaExec(t, `UPDATE organization.deletion_plans SET archived_at=$2,plan_digest=$3 WHERE tenant_id=$1`, d.tenant, spec.ArchivedAt, digest[:])
	if _, err := d.admitWith(t, nativeDeletionPlanService(t, f), "forged-archive-time", func(r *organizationpg.DeletionAdmissionRequest) { r.PlanDigest = digest }); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a forged index archive time opened the restoration window", err)
	}
	if d.cascades(t) != 0 {
		t.Fatal("the forged plan wrote a cascade")
	}
}

func TestDeletionPlanIndexRetainSeesAConcurrentlyCommittedRow(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	var row [12]any
	var generation, version, profileVersion, manifest, tenant, org, cascade, actor, command string
	var archivedAt, retainedAt time.Time
	var digest []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT tenant_id,organization_id,cascade_id,generation::text,organization_version::text,profile_version::text,archived_at,consumer_manifest_version,plan_digest,actor_id,command_id,retained_at FROM organization.deletion_plans WHERE tenant_id=$1`, d.tenant).Scan(&tenant, &org, &cascade, &generation, &version, &profileVersion, &archivedAt, &manifest, &digest, &actor, &command, &retainedAt); err != nil {
		t.Fatal(err)
	}
	row = [12]any{tenant, org, cascade, generation, version, profileVersion, archivedAt, manifest, digest, actor, command, retainedAt}
	d.replicaExec(t, `DELETE FROM organization.deletion_plans WHERE tenant_id=$1`, d.tenant)
	// A concurrent writer inserts the same row and commits only after the
	// Retain retry's insert is waiting on it.
	writer, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(context.WithoutCancel(f.ctx)) }()
	if _, err = writer.Exec(f.ctx, `INSERT INTO organization.deletion_plans(tenant_id,organization_id,cascade_id,generation,organization_version,profile_version,archived_at,consumer_manifest_version,plan_digest,actor_id,command_id,retained_at) VALUES($1,$2,$3,$4::numeric,$5::numeric,$6::numeric,$7,$8,$9,$10,$11,$12)`, row[:]...); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := d.service.Retain(f.ctx, d.retain)
		done <- err
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%INSERT INTO organization.deletion_plans%'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatal("the Retain retry did not wait on the concurrent writer", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the Retain retry never waited on the concurrent writer")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = writer.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal("a Retain retry racing an identical committed row failed", err)
	}
	if n, stored := d.indexed(t); n != 1 || string(stored) != string(d.digest[:]) {
		t.Fatal("the racing writes did not leave exactly the retained plan", n)
	}
}

func TestDeletionAdmissionAcceptsAnotherCurrentOwnerAndLinksTheRetainer(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCaseWith(t, f, true, func(tenant string) {
		f.add(t, tenant, "second", organization.RoleOwner, 1)
	}, organization.OrganizationHoldInitializeUnheld)
	var retainer, retainCommand string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT actor_id,command_id FROM organization.deletion_plans WHERE tenant_id=$1`, d.tenant).Scan(&retainer, &retainCommand); err != nil {
		t.Fatal(err)
	}
	if retainer != transferUser("owner") {
		t.Fatal("the index did not record the retaining owner", retainer)
	}
	second := f.auth(d.tenant, "second")
	result, err := d.admitWith(t, nativeDeletionPlanService(t, f), "second-owner", func(r *organizationpg.DeletionAdmissionRequest) {
		r.Authentication = second
		r.Proof = issueLifecycleProof(t, f.ctx, f.proofOwner, second, identity.UserID(transferUser("second")), 1, organization.Delete)
	})
	if err != nil || result.Receipt.Binding.ActorID != identity.ActorID(transferUser("second")) {
		t.Fatal("another current owner could not admit the retained plan with their own proof", err)
	}
	// The admitted cascade joins its retained plan by key and digest, which
	// names the retaining command and owner.
	var admitter, joinedRetainer, joinedCommand string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.command_id,p.actor_id,p.command_id FROM organization.deletion_cascades c JOIN organization.deletion_plans p USING(tenant_id,organization_id,cascade_id,generation,plan_digest,organization_version) WHERE c.tenant_id=$1`, d.tenant).Scan(&admitter, &joinedRetainer, &joinedCommand); err != nil {
		t.Fatal("the admitted cascade does not join its retained plan", err)
	}
	if admitter != string(result.Receipt.Binding.CommandID) || joinedRetainer != retainer || joinedCommand != retainCommand {
		t.Fatal("the cascade-to-plan join does not name the retainer", admitter, joinedRetainer, joinedCommand)
	}
	// The admission's own audit names the retaining owner and command, not
	// the second owner who admitted it.
	var planActor, planCommand string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT coalesce(convert_from(canonical_record,'UTF8')::jsonb #>> '{attributes,deletion.plan_actor}',''),coalesce(convert_from(canonical_record,'UTF8')::jsonb #>> '{attributes,deletion.plan_command}','') FROM audit.records
 WHERE action='identity.organization.delete' AND convert_from(canonical_record,'UTF8')::jsonb #>> '{attributes,command.id}'=$1`, string(result.Receipt.Binding.CommandID)).Scan(&planActor, &planCommand); err != nil {
		t.Fatal("read the admission audit", err)
	}
	if planActor != retainer || planActor == transferUser("second") || planCommand != retainCommand {
		t.Fatal("the admission audit did not name the retainer apart from the admitter", planActor, planCommand)
	}
}

func TestDeletionPlanIndexRefusesAKeyOfAnotherOrganizationOrAnotherDigest(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	other, err := f.service.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: f.auth(d.tenant, "owner"), CommandID: commandID(t), ID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", Slug: "example-other", Name: "Other", CorrelationID: "organization-test"}, "127.0.0.1")
	commitRole(t, f.orgFixture, other, err)
	taken, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.deletion_plans(tenant_id,organization_id,cascade_id,generation,organization_version,profile_version,archived_at,consumer_manifest_version,plan_digest,actor_id,command_id,retained_at) VALUES($1,'01ARZ3NDEKTSV4RRFFQ69G5FAW',$2,1,1,1,clock_timestamp(),'native-plan-v1',$3,$4,$5,clock_timestamp())`, d.tenant, string(taken), d.digest[:], transferUser("owner"), string(commandID(t))); err != nil {
		t.Fatal("index a plan key on the other organization", err)
	}
	retain := func(label string, mutate func(*organizationpg.DeletionPlanRequest)) error {
		key, err := identity.NewIdempotencyKey([]byte("deletion-plan-retain-" + label))
		if err != nil {
			t.Fatal(err)
		}
		r := d.retain
		r.IdempotencyKey = key
		r.Proof = issueLifecycleProof(t, f.ctx, f.proofOwner, f.auth(d.tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete)
		mutate(&r)
		_, err = d.service.Retain(f.ctx, r)
		return err
	}
	if err := retain("cross-organization", func(r *organizationpg.DeletionPlanRequest) { r.Key.CascadeID = taken }); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("a plan key of another organization was indexed", err)
	}
	// Placing the hold advances the organization version, so the same plan
	// key now yields another digest.
	holds := organizationHoldNativeOwner(t, f, true)
	if _, err := holds.Change(f.ctx, organizationHoldRequest(t, f.auth(d.tenant, organizationHoldPrivacyAdmin), readOrganizationHold(t, f, holds).Record, organization.OrganizationHoldPlace, "deletion-hold-place"), "127.0.0.1"); err != nil {
		t.Fatal("place the hold", err)
	}
	current := lifecycleSnapshot(t, f, d.tenant)
	if err := retain("other-digest", func(r *organizationpg.DeletionPlanRequest) { r.OrganizationVersion = current.Organization.Version }); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("the same plan key was indexed with another digest", err)
	}
	if n, stored := d.indexed(t); n != 1 || string(stored) != string(d.digest[:]) {
		t.Fatal("a refused plan changed the index", n)
	}
}

func TestDeletionAdmissionAnswersNonOwnersIdenticallyForKnownAndUnknownPlans(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCaseWith(t, f, true, func(tenant string) {
		f.add(t, tenant, "member", organization.RoleMember, 1)
	}, organization.OrganizationHoldInitializeUnheld)
	service := nativeDeletionPlanService(t, f)
	for _, caller := range []string{"member", "outsider"} {
		auth := f.auth(d.tenant, caller)
		_, known := d.admitWith(t, service, caller+"-known", func(r *organizationpg.DeletionAdmissionRequest) { r.Authentication = auth })
		_, absent := d.admitWith(t, service, caller+"-unknown", func(r *organizationpg.DeletionAdmissionRequest) {
			r.Authentication = auth
			r.PlanDigest[0] ^= 0xff
		})
		if known == nil || absent == nil || known.Error() != absent.Error() || errors.Is(known, organization.ErrForbidden) != errors.Is(absent, organization.ErrForbidden) {
			t.Fatal("a non-owner can tell a known plan key from an unknown one", caller, known, absent)
		}
		if caller == "member" && !errors.Is(known, organization.ErrForbidden) {
			t.Fatal("a member was not refused as forbidden", known)
		}
	}
	if d.cascades(t) != 0 {
		t.Fatal("a non-owner wrote a cascade")
	}
}

func newDeletionPlanServiceError(t *testing.T, f *ownerFixture) error {
	t.Helper()
	primary, err := passwordpg.NewActionPrimarySource(f.proofOwner, passwordpg.ActionPrimaryConfig{Action: string(organization.Delete), Audience: transferAudience, MaximumAge: 15 * time.Minute, Transport: session.CredentialBearer})
	if err != nil {
		t.Fatal(err)
	}
	_, err = organizationpg.NewDeletionPlanService(f.ctx, slugNativeOperationService(t, f.service), organizationpg.DeletionPlanConfig{Profile: nativeDeletionProfile(), Primary: primary})
	return err
}

func TestDeletionPlanServiceFailsClosedWithoutTheIndex(t *testing.T) {
	const archiveRestoreProfile, selectedDeletionProofTarget = true, true
	bare := newOwnerFixture(t, archiveRestoreProfile, selectedDeletionProofTarget)
	if err := newDeletionPlanServiceError(t, bare); !errors.Is(err, organization.ErrUnavailable) {
		t.Fatal("the deletion plan service started without its index", err)
	}
	// The no-IO checks pass without the index and refuse a bad profile.
	primary, err := passwordpg.NewActionPrimarySource(bare.proofOwner, passwordpg.ActionPrimaryConfig{Action: string(organization.Delete), Audience: transferAudience, MaximumAge: 15 * time.Minute, Transport: session.CredentialBearer})
	if err != nil {
		t.Fatal(err)
	}
	operations := slugNativeOperationService(t, bare.service)
	if err := organizationpg.ValidateDeletionPlanConfig(operations, organizationpg.DeletionPlanConfig{Profile: nativeDeletionProfile(), Primary: primary}); err != nil {
		t.Fatal("the no-IO deletion checks refused a valid profile", err)
	}
	for _, bad := range []func(*organization.DeletionPreparationConfig){
		func(p *organization.DeletionPreparationConfig) { p.ProofAudience = "other-audience" },
		func(p *organization.DeletionPreparationConfig) { p.Consumers = p.Consumers[1:] },
		func(p *organization.DeletionPreparationConfig) { p.Version = 2 },
	} {
		profile := nativeDeletionProfile()
		bad(&profile)
		if err := organizationpg.ValidateDeletionPlanConfig(operations, organizationpg.DeletionPlanConfig{Profile: profile, Primary: primary}); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("the no-IO deletion checks accepted a bad profile", err)
		}
	}
}

func TestDeletionPlanServiceFailsClosedWithADisabledIndexGuard(t *testing.T) {
	f := deletionAdmissionFixture(t)
	if err := newDeletionPlanServiceError(t, f); err != nil {
		t.Fatal("the deletion plan service refused its guarded index", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE organization.deletion_plans DISABLE TRIGGER organization_deletion_plan_truncate_guard`); err != nil {
		t.Fatal(err)
	}
	if err := newDeletionPlanServiceError(t, f); !errors.Is(err, organization.ErrUnavailable) {
		t.Fatal("the deletion plan service started with a disabled index guard", err)
	}
}

func TestDeletionPlanServiceFailsClosedWithoutTheLookupIndex(t *testing.T) {
	f := deletionAdmissionFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP INDEX organization.organization_deletion_plan_lookup`); err != nil {
		t.Fatal(err)
	}
	if err := newDeletionPlanServiceError(t, f); !errors.Is(err, organization.ErrUnavailable) {
		t.Fatal("the deletion plan service started without its lookup index", err)
	}
	// A non-unique index under the same name is not the lookup index.
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE INDEX organization_deletion_plan_lookup ON organization.deletion_plans(tenant_id,organization_id,organization_version,plan_digest)`); err != nil {
		t.Fatal(err)
	}
	if err := newDeletionPlanServiceError(t, f); !errors.Is(err, organization.ErrUnavailable) {
		t.Fatal("the deletion plan service accepted a non-unique lookup index", err)
	}
}

func TestDeletionAdmissionCitesOneOfTwoPlansForTheSameVersion(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	cascade, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("deletion-plan-retain-second"))
	if err != nil {
		t.Fatal(err)
	}
	second := d.retain
	second.IdempotencyKey, second.Key.CascadeID = key, cascade
	second.Proof = issueLifecycleProof(t, f.ctx, f.proofOwner, f.auth(d.tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete)
	custody, err := d.service.Retain(f.ctx, second)
	if err != nil {
		t.Fatal("retain a second plan for the same version", err)
	}
	_, plan, err := custody.Original()
	if err != nil {
		t.Fatal(err)
	}
	digest := plan.Digest()
	var plans int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*)::int FROM organization.deletion_plans WHERE tenant_id=$1 AND organization_version=$2::numeric`, d.tenant, strconv.FormatUint(d.retain.OrganizationVersion, 10)).Scan(&plans); err != nil || plans != 2 || digest == d.digest {
		t.Fatal("two plans for the same version were not indexed apart", plans, err)
	}
	result, err := d.admitWith(t, nativeDeletionPlanService(t, f), "second-plan", func(r *organizationpg.DeletionAdmissionRequest) { r.PlanDigest = digest })
	if err != nil || result.Cascade == nil || result.Cascade.CascadeID != cascade {
		t.Fatal("the second plan was not admitted", err)
	}
	var admitted string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT cascade_id FROM organization.deletion_cascades WHERE tenant_id=$1`, d.tenant).Scan(&admitted); err != nil || admitted != string(cascade) {
		t.Fatal("the cascade row does not carry the cited plan's cascade", admitted, err)
	}
}

func TestDeletionPlanAndAdmissionMayShareOneRequestKey(t *testing.T) {
	f := deletionAdmissionFixture(t)
	d := archivedDeletionCase(t, f, true, organization.OrganizationHoldInitializeUnheld)
	// The plan was retained under d.retain.IdempotencyKey; admission reuses it.
	r := organizationpg.DeletionAdmissionRequest{Authentication: f.auth(d.tenant, "owner"), IdempotencyKey: d.retain.IdempotencyKey, OrganizationID: d.retain.Key.OrganizationID, OrganizationVersion: d.retain.OrganizationVersion, PlanDigest: d.digest, Proof: issueLifecycleProof(t, f.ctx, f.proofOwner, f.auth(d.tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete), Reason: "maintenance", CorrelationID: "deletion-admit"}
	service := nativeDeletionPlanService(t, f)
	result, err := service.Admit(f.ctx, r, "127.0.0.1")
	if err != nil || result.Cascade == nil || result.Cascade.CascadeID != d.retain.Key.CascadeID {
		t.Fatal("admission under the plan's request key collided with the plan", err)
	}
	if again, err := service.Admit(f.ctx, r, "127.0.0.1"); err != nil || !reflect.DeepEqual(again, result) {
		t.Fatal("the shared-key admission replay changed", err)
	}
}
