package organization_test

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	organization "github.com/faustbrian/go-organization"
)

type organizationHoldReader struct {
	snapshot organization.OrganizationHoldObservation
	reads    int
}

func (r *organizationHoldReader) ReadOrganizationHold(context.Context, organization.OrganizationHoldQuery) (organization.OrganizationHoldObservation, error) {
	r.reads++
	return r.snapshot, nil
}

type organizationHoldPolicy struct {
	allow        bool
	calls        int
	last         authorization.DecisionContext
	beforeReturn func()
}

func (p *organizationHoldPolicy) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	p.calls++
	p.last = c
	if p.beforeReturn != nil {
		p.beforeReturn()
	}
	outcome := authorization.Deny
	if p.allow && string(c.Request.Action) == string(organization.Update) && c.Request.Resource.Type == "organization.legal-hold" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

func organizationHoldFixture(t *testing.T) (*organization.OrganizationHoldPreparer, organization.OrganizationHoldRequest, *organizationHoldReader, *organizationHoldPolicy, *policyOwner) {
	t.Helper()
	core, auth, _, owner, _ := transferFixture(t)
	owner.view.Organization.Active = false
	record := organization.OrganizationHoldRecord{TenantID: auth.TenantID, OrganizationID: "org", OrganizationVersion: 7, State: organization.OrganizationHoldUnknown}
	reader := &organizationHoldReader{snapshot: organization.OrganizationHoldObservation{Record: record, Organization: owner.view.Organization, Lifecycle: organization.LifecycleArchived}}
	policy := &organizationHoldPolicy{allow: true}
	profile := organization.OrganizationHoldProfile{Version: 1, TenantID: auth.TenantID, ActorID: "actor", AuthorityID: "selected-legal-authority", PolicyVersion: 1}
	p, err := organization.NewOrganizationHoldPreparer(core, reader, organization.OrganizationHoldConfig{Profile: profile, Authorization: policy})
	if err != nil {
		t.Fatal(err)
	}
	request := transferRequest(t, auth)
	r := organization.OrganizationHoldRequest{Authentication: auth, CommandID: request.CommandID, Expected: record, Change: organization.OrganizationHoldInitializeUnheld, Reason: "legal-retention", CorrelationID: "selected-hold"}
	return p, r, reader, policy, owner
}

func TestOrganizationHoldRequiresExplicitAuthorityAndIsReadOnly(t *testing.T) {
	p, request, reader, policy, owner := organizationHoldFixture(t)
	prepared, err := p.Prepare(t.Context(), request)
	if err != nil {
		t.Fatal("explicit configured authority could not prepare unknown enrollment", err)
	}
	in, err := prepared.Input()
	if err != nil || in.Binding.OperationID != string(organization.Update) || in.Binding.SchemaID != "organization-legal-hold" || in.Before != request.Expected || in.After.State != organization.OrganizationHoldUnheld || in.After.Version != 1 || in.After.OrganizationVersion != 8 || reader.reads != 2 || owner.writes != 0 {
		t.Fatal("hold preparation changed original scope or mutated", err)
	}
	if policy.calls != 2 || policy.last.Request.Resource.Type != "organization.legal-hold" || policy.last.Request.Resource.ID != "org" {
		t.Fatal("ordinary update authorization substituted for hold authority")
	}
}

func TestOrganizationHoldOrdinaryOwnerForeignStaleAndUnknownDenials(t *testing.T) {
	for _, variant := range []string{"ordinary-owner-only", "foreign-tenant", "foreign-organization", "stale-org", "stale-hold", "unknown-place", "held-place", "released-during-policy"} {
		t.Run(variant, func(t *testing.T) {
			p, r, reader, policy, owner := organizationHoldFixture(t)
			want := organization.ErrConflict
			switch variant {
			case "ordinary-owner-only":
				policy.allow = false
				want = organization.ErrForbidden
			case "foreign-tenant":
				reader.snapshot.Record.TenantID = "other"
				want = organization.ErrForbidden
			case "foreign-organization":
				reader.snapshot.Organization.ID = "other"
				want = organization.ErrForbidden
			case "stale-org":
				r.Expected.OrganizationVersion++
			case "stale-hold":
				r.Expected.State = organization.OrganizationHoldUnheld
				r.Expected.Version = 1
				r.Change = organization.OrganizationHoldPlace
			case "unknown-place":
				r.Change = organization.OrganizationHoldPlace
			case "held-place":
				reader.snapshot.Record.State = organization.OrganizationHoldHeld
				reader.snapshot.Record.Version = 2
				r.Expected = reader.snapshot.Record
				r.Change = organization.OrganizationHoldPlace
			case "released-during-policy":
				policy.beforeReturn = func() {
					reader.snapshot.Record.OrganizationVersion++
					reader.snapshot.Organization.Version++
					reader.snapshot.Record.Version = 1
					reader.snapshot.Record.State = organization.OrganizationHoldUnheld
				}
			}
			prepared, err := p.Prepare(t.Context(), r)
			if !errors.Is(err, want) || owner.writes != 0 {
				t.Fatal("unauthorized/foreign/stale hold preparation accepted", err)
			}
			if _, err := prepared.Input(); err == nil {
				t.Fatal("denial returned hold intent")
			}
		})
	}
}

func TestOrganizationHoldReleaseNeverRevivesOldUnheldRecord(t *testing.T) {
	_, r, _, _, _ := organizationHoldFixture(t)
	initial, err := r.Expected.Next(organization.OrganizationHoldInitializeUnheld)
	if err != nil {
		t.Fatal(err)
	}
	held, err := initial.Next(organization.OrganizationHoldPlace)
	if err != nil || held.State != organization.OrganizationHoldHeld {
		t.Fatal(err)
	}
	if err := held.RequireUnheld(initial); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("held record permitted erasure", err)
	}
	released, err := held.Next(organization.OrganizationHoldRelease)
	if err != nil || released.Version != initial.Version+2 || released.OrganizationVersion != initial.OrganizationVersion+2 {
		t.Fatal("release failed monotonic authority", err)
	}
	if err := released.RequireUnheld(initial); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("release revived old unheld authority", err)
	}
	if err := released.RequireUnheld(released); err != nil {
		t.Fatal("current exact unheld observation rejected", err)
	}
	if err := r.Expected.RequireUnheld(initial); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("unknown legacy state inferred unheld", err)
	}
}

func TestOrganizationHoldMissingPolicyAndConfiguredActorNeverFallBackToOwner(t *testing.T) {
	core, auth, _, owner, ordinary := transferFixture(t)
	record := organization.OrganizationHoldRecord{TenantID: auth.TenantID, OrganizationID: "org", OrganizationVersion: owner.view.Organization.Version, State: organization.OrganizationHoldUnknown}
	reader := new(organizationHoldReader)
	profile := organization.OrganizationHoldProfile{Version: 1, TenantID: auth.TenantID, ActorID: "actor", AuthorityID: "legal-authority", PolicyVersion: 1}
	if _, err := organization.NewOrganizationHoldPreparer(core, reader, organization.OrganizationHoldConfig{Profile: profile}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("ordinary policy substituted for absent configured authority", err)
	}
	profile.ActorID = "other"
	p, err := organization.NewOrganizationHoldPreparer(core, reader, organization.OrganizationHoldConfig{Profile: profile, Authorization: &organizationHoldPolicy{allow: true}})
	if err != nil {
		t.Fatal(err)
	}
	request := transferRequest(t, auth)
	_, err = p.Prepare(t.Context(), organization.OrganizationHoldRequest{Authentication: auth, CommandID: request.CommandID, Expected: record, Change: organization.OrganizationHoldInitializeUnheld, Reason: "legal-retention", CorrelationID: "hold"})
	if !errors.Is(err, organization.ErrForbidden) || reader.reads != 0 || ordinary.calls != 0 {
		t.Fatal("current owner replaced configured authoritative actor", err)
	}
}

func TestOrganizationHoldCurrentReadUsesExactConfiguredAuthority(t *testing.T) {
	p, r, reader, policy, owner := organizationHoldFixture(t)
	got, err := p.Get(t.Context(), organization.OrganizationHoldReadRequest{Authentication: r.Authentication, OrganizationID: r.Expected.OrganizationID, CorrelationID: r.CorrelationID})
	if err != nil || got != reader.snapshot || owner.writes != 0 {
		t.Fatal("current legal authority read failed or mutated", err)
	}
	policy.allow = false
	if got, err := p.Get(t.Context(), organization.OrganizationHoldReadRequest{Authentication: r.Authentication, OrganizationID: r.Expected.OrganizationID, CorrelationID: r.CorrelationID}); !errors.Is(err, organization.ErrForbidden) || got != (organization.OrganizationHoldObservation{}) {
		t.Fatal("ordinary owner read protected hold state", err)
	}
}

// The configured privacy administrator needs no organization membership, and
// the organization's ordinary owner/update policy is never consulted.
func TestOrganizationHoldPrivacyAdministratorNeedsNoMembership(t *testing.T) {
	p, request, _, policy, owner := organizationHoldFixture(t)
	owner.view.Actor = organization.Member{}
	owner.view.OwnerCount = 0
	if _, err := p.Prepare(t.Context(), request); err != nil {
		t.Fatal("a non-member privacy administrator could not prepare a hold change", err)
	}
	if policy.calls != 2 || policy.last.Request.Resource.Type != "organization.legal-hold" {
		t.Fatal("the hold decision did not come from the legal-hold policy alone", policy.calls)
	}
}
