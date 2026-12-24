package organization_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	organization "github.com/faustbrian/go-organization"
)

type deletionPlanReader struct {
	observation organization.DeletionPlanObservation
	reads       int
}

func (r *deletionPlanReader) ReadDeletionPlan(context.Context, organization.DeletionPlanQuery) (organization.DeletionPlanObservation, error) {
	r.reads++
	return r.observation, nil
}

func deletionPreparationFixture(t *testing.T) (*organization.DeletionPreparer, organization.DeletionPrepareRequest, *deletionPlanReader, *policyOwner, *recordingPolicy, *policyClock) {
	t.Helper()
	s, a, at, owner, policy := transferFixture(t)
	key, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	var consumers []organization.DeletionConsumerContract
	for _, id := range organization.OrganizationDeletionConsumers() {
		consumers = append(consumers, organization.DeletionConsumerContract{ID: id, Version: 1})
	}
	plan, err := organization.NewDeletionPlan(organization.DeletionPlanSpec{Key: organization.DeletionPlanKey{TenantID: a.TenantID, OrganizationID: "org", CascadeID: key, Generation: 1}, OrganizationVersion: 7, ProfileVersion: 1, ArchivedAt: at.now.Add(-organization.DeletionRestoreWindow), ConsumerManifestVersion: "organization-delete-v1", Consumers: consumers})
	if err != nil {
		t.Fatal(err)
	}
	owner.view.Organization.Active = false
	hold := organization.OrganizationHoldRecord{TenantID: owner.view.Organization.TenantID, OrganizationID: owner.view.Organization.ID, OrganizationVersion: owner.view.Organization.Version, Version: 1, State: organization.OrganizationHoldUnheld}
	reader := &deletionPlanReader{observation: organization.DeletionPlanObservation{Plan: plan, Organization: owner.view.Organization, Actor: owner.view.Actor, OwnerCount: owner.view.OwnerCount, State: organization.LifecycleArchived, Hold: hold}}
	p, err := organization.NewDeletionPreparer(s, reader, organization.DeletionPreparationConfig{Version: 1, ProofAudience: "organization-action", ConsumerManifestVersion: "organization-delete-v1", Consumers: consumers})
	if err != nil {
		t.Fatal(err)
	}
	r := transferRequest(t, a)
	r.Proof.Action = string(organization.Delete)
	spec, _ := plan.Spec()
	req := organization.DeletionPrepareRequest{Authentication: a, CommandID: r.CommandID, Key: spec.Key, OrganizationVersion: 7, PlanDigest: plan.Digest(), Reason: "organization-closure", CorrelationID: "deletion", Proof: r.Proof}
	return p, req, reader, owner, policy, at
}

func TestDeletionPreparationReadsOriginalPlanWithoutMutation(t *testing.T) {
	p, req, reader, owner, policy, _ := deletionPreparationFixture(t)
	prepared, err := p.Prepare(t.Context(), req)
	if err != nil {
		t.Fatal("current archived owner could not prepare exact original deletion plan", err)
	}
	in, err := prepared.Input()
	if err != nil || in.Plan.Digest() != req.PlanDigest || in.Binding.OperationID != string(organization.Delete) || in.Binding.SchemaID != "organization-deletion" || in.Binding.RecordID != "org" || in.Binding.UserID != "actor" || in.Proof != req.Proof || in.RestoreWindow != organization.DeletionRestoreWindow || in.TombstoneLifetime != organization.DeletionTombstoneLifetime || in.Hold != reader.observation.Hold || reader.reads != 2 || owner.writes != 0 {
		t.Fatal("preparation changed plan/proof scope or mutated", err)
	}
	if string(policy.last.Request.Action) != string(organization.Delete) || policy.last.Request.Resource.ID != "org" {
		t.Fatal("deletion borrowed archive or membership authorization")
	}
}

func TestDeletionPreparationDeniesHeldForeignAndChangedOriginalPlan(t *testing.T) {
	for _, mode := range []string{"hold-foreign", "foreign-plan", "changed-digest", "generation", "pending", "held-cascade", "closed", "same-plan-changed-after-policy"} {
		t.Run(mode, func(t *testing.T) {
			p, req, reader, owner, policy, _ := deletionPreparationFixture(t)
			want := organization.ErrConflict
			spec, _ := reader.observation.Plan.Spec()
			switch mode {
			case "hold-foreign":
				reader.observation.Hold.OrganizationID = "other"
				want = organization.ErrUnavailable
			case "foreign-plan":
				spec.Key.TenantID = "foreign"
				reader.observation.Plan, _ = organization.NewDeletionPlan(spec)
				want = organization.ErrForbidden
			case "changed-digest":
				req.PlanDigest[0] ^= 1
			case "generation":
				req.Key.Generation++
			case "pending", "held-cascade", "closed":
				status := organization.CascadeDeletionPending
				if mode == "held-cascade" {
					status = organization.CascadeArchivedHeld
				}
				if mode == "closed" {
					status = organization.CascadeDeleted
				}
				reader.observation.Cascade = &organization.LifecycleCascadeResult{CascadeID: req.Key.CascadeID, Generation: req.Key.Generation, Status: status}
			case "same-plan-changed-after-policy":
				policy.beforeReturn = func() { spec.Consumers[0].Version++; reader.observation.Plan, _ = organization.NewDeletionPlan(spec) }
			}
			prepared, err := p.Prepare(t.Context(), req)
			if !errors.Is(err, want) || owner.writes != 0 {
				t.Fatal("held/foreign/different original plan was prepared", err)
			}
			if _, err := prepared.Input(); !errors.Is(err, organization.ErrInvalidInput) {
				t.Fatal("denial returned preparation custody")
			}
		})
	}
}

func TestDeletionPreparationPreservesActionPolicyAndOriginalDeadline(t *testing.T) {
	for _, mode := range []string{"archive-proof", "nonowner", "policy-deny", "restore-window", "policy-expired-proof"} {
		t.Run(mode, func(t *testing.T) {
			p, req, reader, owner, policy, at := deletionPreparationFixture(t)
			want := organization.ErrForbidden
			switch mode {
			case "archive-proof":
				req.Proof.Action = string(organization.Archive)
			case "nonowner":
				reader.observation.Actor.Role = organization.RoleAdministrator
			case "policy-deny":
				policy.outcome = authorization.Deny
			case "restore-window":
				spec, _ := reader.observation.Plan.Spec()
				spec.ArchivedAt = spec.ArchivedAt.Add(time.Microsecond)
				reader.observation.Plan, _ = organization.NewDeletionPlan(spec)
				req.PlanDigest = reader.observation.Plan.Digest()
				want = organization.ErrConflict
			case "policy-expired-proof":
				req.Proof.Proof.ExpiresAt = at.now.Add(time.Second)
				policy.beforeReturn = func() { at.now = req.Proof.Proof.ExpiresAt }
			}
			prepared, err := p.Prepare(t.Context(), req)
			if !errors.Is(err, want) || owner.writes != 0 {
				t.Fatal("deletion preparation bypassed current action/policy/window", err)
			}
			if _, err := prepared.Input(); err == nil {
				t.Fatal("denied preparation exposed custody")
			}
		})
	}
}

func TestDeletionPlanOwnsCanonicalConsumerSnapshot(t *testing.T) {
	_, _, reader, _, _, _ := deletionPreparationFixture(t)
	spec, _ := reader.observation.Plan.Spec()
	plan, err := organization.NewDeletionPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	digest := plan.Digest()
	spec.Consumers[0].Version++
	retained, _ := plan.Spec()
	if retained.Consumers[0].Version == spec.Consumers[0].Version || plan.Digest() != digest {
		t.Fatal("caller changed frozen deletion plan")
	}
	changed, err := organization.NewDeletionPlan(spec)
	if err != nil || changed.Digest() == digest {
		t.Fatal("consumer contract change did not change original intent", err)
	}
	for i, j := 0, len(retained.Consumers)-1; i < j; i, j = i+1, j-1 {
		retained.Consumers[i], retained.Consumers[j] = retained.Consumers[j], retained.Consumers[i]
	}
	reordered, err := organization.NewDeletionPlan(retained)
	if err != nil || reordered.Digest() != digest {
		t.Fatal("equivalent consumer ordering changed canonical plan", err)
	}
}

// Preparation carries a placed or uninitialized hold into the input instead of
// refusing it: the native owner refuses it in its locked Work, so the refusal
// is journaled as an audited terminal outcome.
func TestDeletionPreparationCarriesTheHoldForTheNativeRefusal(t *testing.T) {
	for name, hold := range map[string]struct {
		state   organization.OrganizationHoldState
		version uint64
	}{"held": {organization.OrganizationHoldHeld, 2}, "uninitialized": {organization.OrganizationHoldUnknown, 0}} {
		t.Run(name, func(t *testing.T) {
			p, req, reader, owner, _, _ := deletionPreparationFixture(t)
			reader.observation.Hold.State, reader.observation.Hold.Version = hold.state, hold.version
			prepared, err := p.Prepare(t.Context(), req)
			if err != nil || owner.writes != 0 {
				t.Fatal("preparation refused instead of carrying the hold", err)
			}
			in, err := prepared.Input()
			if err != nil || in.Hold != reader.observation.Hold {
				t.Fatal("the prepared input lost the observed hold", err)
			}
		})
	}
}
