//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type activeRolePolicy struct {
	base authorization.Service
	deny bool
}

func (p activeRolePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action != authorization.Action(organization.ActiveRoleGet) {
		return p.base.Decide(ctx, c)
	}
	outcome := authorization.Deny
	if !p.deny && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Tenant == baselineTenant && c.Request.Resource.Type == "organization" && c.PolicyRevision == 9 {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, ctx.Err()
}

func TestActiveRolePostgresCurrentSelectedMemberDisplay(t *testing.T) {
	f := newActiveOrganizationFixture(t)
	target := f.create(t, "active-role-display")
	f.installSelectionPreservingPopulatedRows(t)
	participant, config := selectionOrganizationComposition(t, f.pool, f.sessions, f.profile, f.lookup, f.keys, f.material, organization.DynamicRoleConfig{}, nil, nil, true)
	config.Authorization = activeRolePolicy{base: config.Authorization}
	source, err := organizationpg.NewService(participant, config)
	if err != nil {
		t.Fatal(err)
	}
	operations := f.operationsFromSource(t, f.pool, source, config.Authorization)
	r := organization.ActiveOrganizationReadRequest{Authentication: f.member, CorrelationID: "active-role-display"}
	absent, err := operations.GetActiveRole(f.ctx, r)
	if err != nil || absent.Selected || absent.StaticRole != (organization.StaticRoleDescriptor{}) || len(absent.DynamicRoles) != 0 {
		t.Fatal("unselected role display must be explicit none", err)
	}
	f.selectForAuthority(t, f.member, target, "active-role-select")
	selected, err := operations.GetActiveRole(f.ctx, r)
	if err != nil || !selected.Selected || selected.StaticRole.Role != organization.RoleMember || selected.StaticRole.OrganizationID != target || selected.StaticRole.TenantID != baselineTenant || selected.StaticRole.PolicyID != config.Core.PolicyID || selected.StaticRole.PolicyVersion != 9 || selected.OrganizationVersion == 0 || selected.MemberVersion == 0 || selected.MemberAuthorizationVersion == 0 || len(selected.DynamicRoles) != 0 {
		t.Fatalf("current native selected-member descriptor/epochs: %+v %v", selected, err)
	}
	direct, err := source.GetActiveRole(f.ctx, r)
	if err != nil || !reflect.DeepEqual(direct, selected) {
		t.Fatal("native surfaces disagree on the current role display", err)
	}
	deniedConfig := config
	deniedConfig.Authorization = activeRolePolicy{base: config.Authorization, deny: true}
	deniedSource, err := organizationpg.NewService(participant, deniedConfig)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := deniedSource.GetActiveRole(f.ctx, r)
	if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(denied, organization.ActiveRoleSummary{}) {
		t.Fatal("display action denial must return no role metadata", err)
	}
	native := f.native(t, f.pool)
	removal, err := native.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: target, OrganizationVersion: selected.OrganizationVersion, UserID: f.memberID, MemberVersion: selected.MemberVersion, CorrelationID: "active-role-remove"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	removed, err := native.Execute(f.ctx, removal)
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native fixture member removal", err)
	}
	denied, err = operations.GetActiveRole(f.ctx, r)
	if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(denied, organization.ActiveRoleSummary{}) {
		t.Fatal("removed member must not retain its display", err)
	}
}
