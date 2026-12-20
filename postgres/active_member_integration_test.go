//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"testing"
)

type activeMemberPolicy struct{ base authorization.Service }

func (p activeMemberPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == authorization.Action(organization.ActiveMemberGet) && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Tenant == baselineTenant && c.Request.Resource.Type == "organization" && c.PolicyRevision == 9 {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, ctx.Err()
	}
	return p.base.Decide(ctx, c)
}

func TestActiveMemberPostgresCurrentSelectionAndRemovedDenial(t *testing.T) {
	f := newActiveOrganizationFixture(t)
	target := f.create(t, "active-member-current")
	f.installSelectionPreservingPopulatedRows(t)
	participant, config := selectionOrganizationComposition(t, f.pool, f.sessions, f.profile, f.lookup, f.keys, f.material, organization.DynamicRoleConfig{}, nil, nil, true)
	config.Authorization = activeMemberPolicy{base: config.Authorization}
	source, err := organizationpg.NewService(participant, config)
	if err != nil {
		t.Fatal(err)
	}
	operations := f.operationsFromSource(t, f.pool, source, config.Authorization)
	r := organization.ActiveOrganizationReadRequest{Authentication: f.member, CorrelationID: "active-member-current"}
	absent, err := operations.GetActiveMember(f.ctx, r)
	if err != nil || absent.Selected || absent.Member != (organization.Member{}) {
		t.Fatal("unselected must be explicit none", err)
	}
	f.selectForAuthority(t, f.member, target, "active-member-select")
	selected, err := operations.GetActiveMember(f.ctx, r)
	if err != nil || !selected.Selected || selected.Member.UserID != f.memberID || selected.Member.OrganizationID != target || !selected.Member.Active {
		t.Fatal("current selected membership", err)
	}
	view, err := operations.GetActiveOrganization(f.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	native := f.native(t, f.pool)
	removal, err := native.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: target, OrganizationVersion: view.Organization.Version, UserID: f.memberID, MemberVersion: selected.Member.Version, CorrelationID: "active-member-remove"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	removed, err := native.Execute(f.ctx, removal)
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native removal", err)
	}
	denied, err := operations.GetActiveMember(f.ctx, r)
	if !errors.Is(err, organization.ErrForbidden) || denied != (organization.ActiveMemberView{}) {
		t.Fatal("removed member disclosed selection", err)
	}
}
