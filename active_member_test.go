package organization_test

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func TestActiveMemberUsesOnlyExactSessionSelection(t *testing.T) {
	s, auth, _, owner, policy, reader := activeOrganizationFixture(t)
	r := organization.ActiveOrganizationReadRequest{Authentication: auth, CorrelationID: "active-member"}
	absent, err := s.GetActiveMember(t.Context(), r)
	if err != nil || absent.Selected || absent.Member != (organization.Member{}) {
		t.Fatal("unselected session must return explicit none", err)
	}
	id, _ := identity.NewCommandID()
	command, err := s.PrepareActiveSet(t.Context(), organization.ActiveOrganizationRequest{Authentication: auth, CommandID: id, SessionID: "session-a", OrganizationID: "org", CorrelationID: "select-member"})
	if err != nil {
		t.Fatal(err)
	}
	x, _ := command.Input()
	transition, _ := x.ActiveOrganization.Bindings()
	spec, _ := transition.Successor.Bindings()
	reader.observation.Session, reader.observation.Current = transition.Successor, spec.Authority
	selected, err := s.GetActiveMember(t.Context(), r)
	if err != nil || !selected.Selected || selected.Member != owner.view.Actor || policy.last.Request.Action != authorization.Action(organization.ActiveMemberGet) {
		t.Fatal("active membership must come from the selected session and exact policy", err)
	}
	policy.beforeReturn = func() { owner.view.Actor.Active = false }
	denied, err := s.GetActiveMember(t.Context(), r)
	if !errors.Is(err, organization.ErrForbidden) || denied != (organization.ActiveMemberView{}) {
		t.Fatal("removed member must not disclose a stale selected membership", err)
	}
}

func TestActiveMemberReconstructedAuthorityComparison(t *testing.T) {
	for _, changed := range []bool{false, true} {
		name := "equivalent"
		if changed {
			name = "changed-binding"
		}
		t.Run(name, func(t *testing.T) {
			s, auth, _, _, policy, reader := activeOrganizationFixture(t)
			policy.beforeReturn = func() {
				spec, err := reader.observation.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				bindings, err := spec.Authority.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				if changed {
					bindings.Authorization.Version++
				}
				reconstructed, err := session.NewAuthoritySnapshot(bindings)
				if err != nil {
					t.Fatal(err)
				}
				if reconstructed == spec.Authority {
					t.Fatal("fixture must reconstruct independent authority custody")
				}
				spec.Authority = reconstructed
				reader.observation.Session, err = session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
				reader.observation.Current = reconstructed
			}
			out, err := s.GetActiveMember(t.Context(), organization.ActiveOrganizationReadRequest{Authentication: auth, CorrelationID: "reconstructed-member"})
			if changed {
				if !errors.Is(err, organization.ErrForbidden) || out != (organization.ActiveMemberView{}) {
					t.Fatal("changed binding must deny without disclosure", err)
				}
				return
			}
			if err != nil || out.Selected || out.SessionID != "session-a" || out.SessionVersion != 1 {
				t.Fatal("equivalent reconstructed observation must remain admissible", err)
			}
		})
	}
}

func TestActiveMemberDeniesPolicyWithoutDisclosingMembership(t *testing.T) {
	s, auth, _, _, policy, _ := activeOrganizationFixture(t)
	policy.outcome = authorization.Deny
	out, err := s.GetActiveMember(t.Context(), organization.ActiveOrganizationReadRequest{Authentication: auth, CorrelationID: "denied-member"})
	if !errors.Is(err, organization.ErrForbidden) || out != (organization.ActiveMemberView{}) {
		t.Fatal("member read must require its own policy even without selection", err)
	}
}
