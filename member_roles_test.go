package organization_test

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func memberRolesFixtureConfig() organization.DynamicRoleConfig {
	return organization.DynamicRoleConfig{Version: 1, MaximumRoles: 100, Catalog: []organization.Permission{{ID: "read", Action: "document.read", ResourceType: "document"}}}
}

func TestUpdateMemberRolesFreezesSortedSetUnderDistinctSchema(t *testing.T) {
	roles := memberRolesFixtureConfig()
	s, a, _, owner, _ := policyFixtureConfig(t, organization.TeamConfig{}, organization.DomainConfig{}, roles)
	r := memberRequest(t, a)
	// The static role is unchanged; the custom role set itself is the change.
	r.Role = owner.view.Target.Role
	c, err := s.PrepareUpdateMemberRoles(t.Context(), r, []organization.ID{"reviewer", "auditor"})
	if err != nil {
		t.Fatal(err)
	}
	x, err := c.Input()
	if err != nil || x.Operation != organization.UpdateMember || x.Role != r.Role || x.Target != owner.view.Target || owner.writes != 0 {
		t.Fatal("role set update lost exact member intent", err)
	}
	if x.MemberRoles.Policy != roles.Fingerprint() || !reflect.DeepEqual(x.MemberRoles.RoleIDs, []organization.ID{"auditor", "reviewer"}) {
		t.Fatal("role set was not frozen sorted under the deployed policy", x.MemberRoles)
	}
	if x.Binding.SchemaID != organization.MemberRolesCommandSchema || x.Descriptor().SchemaID != organization.MemberRolesCommandSchema || organization.UpdateMember.Descriptor().SchemaID == organization.MemberRolesCommandSchema {
		t.Fatal("role set shares the static-only command schema", x.Binding.SchemaID)
	}
	x.MemberRoles.RoleIDs[0] = "changed"
	if again, _ := c.Input(); again.MemberRoles.RoleIDs[0] != "auditor" {
		t.Fatal("command input exposed its frozen role set")
	}
	got, err := s.Execute(t.Context(), c, outcomeOwner(func(c organization.Command) (organization.StoreResult, error) {
		x, err := c.Input()
		if err != nil {
			return organization.StoreResult{}, err
		}
		return organization.StoreResult{OrganizationID: x.Organization.ID, MemberID: x.TargetUser.ID, Receipt: identity.CommandResult{Binding: x.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "role-set-audit", Feature: &identity.FeatureReceipt{Operation: x.Descriptor(), BeforeVersion: 7, AfterVersion: 8}}}, nil
	}))
	if err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("role set receipt under its own schema", err)
	}
	recovery := organization.OperationRecoveryRequest{Authentication: a, Binding: got.Receipt.Binding}
	if recovery.Validate() != nil {
		t.Fatal("role set binding is not recoverable")
	}
	empty, err := s.PrepareUpdateMemberRoles(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), nil)
	if x, _ := empty.Input(); err != nil || x.MemberRoles.RoleIDs == nil || len(x.MemberRoles.RoleIDs) != 0 || x.MemberRoles.Policy == "" {
		t.Fatal("empty role set must still select clearing", err)
	}
}

func memberRequestWithRole(t *testing.T, a organization.Authentication, role organization.Role) organization.MemberRequest {
	r := memberRequest(t, a)
	r.Role = role
	return r
}

func TestUpdateMemberRolesRejectsInvalidSetsAndDisabledRoles(t *testing.T) {
	tooMany := make([]organization.ID, organization.MaximumMemberDynamicRoles+1)
	for i := range tooMany {
		tooMany[i] = organization.ID(fmt.Sprintf("role-%02d", i))
	}
	for name, ids := range map[string][]organization.ID{"duplicate": {"auditor", "auditor"}, "static": {"owner"}, "unsafe": {"bad\nrole"}, "empty-id": {""}, "too-many": tooMany, "long": {organization.ID(strings.Repeat("r", 129))}} {
		t.Run(name, func(t *testing.T) {
			s, a, _, owner, _ := policyFixtureConfig(t, organization.TeamConfig{}, organization.DomainConfig{}, memberRolesFixtureConfig())
			if c, err := s.PrepareUpdateMemberRoles(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), ids); !errors.Is(err, organization.ErrInvalidInput) || c != (organization.Command{}) {
				t.Fatal("invalid role set admitted", err)
			}
			op := organization.MemberRolesUpdateOperationRequest{DynamicRoleIDs: ids}
			if op.Validate() == nil {
				t.Fatal("invalid role set passed request validation")
			}
		})
	}
	s, a, _, owner, _ := policyFixture(t)
	if _, err := s.PrepareUpdateMemberRoles(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), []organization.ID{"auditor"}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("role set admitted without dynamic roles", err)
	}
	if max, err := organization.CanonicalMemberRoleIDs(tooMany[:organization.MaximumMemberDynamicRoles]); err != nil || len(max) != 31 {
		t.Fatal("maximum role set rejected", err)
	}
}

func TestUpdateMemberRolesKeepsStaticOnlyConflictAndAuthority(t *testing.T) {
	s, a, _, owner, _ := policyFixtureConfig(t, organization.TeamConfig{}, organization.DomainConfig{}, memberRolesFixtureConfig())
	if _, err := s.PrepareUpdateMember(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role)); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("static-only update admitted an unchanged role", err)
	}
	owner.view.Actor.Role = organization.RoleMember
	if _, err := s.PrepareUpdateMemberRoles(t.Context(), memberRequestWithRole(t, a, organization.RoleMember), []organization.ID{"auditor"}); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("plain member replaced roles", err)
	}
	owner.view.Actor.Role = organization.RoleOwner
	stale := memberRequestWithRole(t, a, owner.view.Target.Role)
	stale.MemberVersion++
	if _, err := s.PrepareUpdateMemberRoles(t.Context(), stale, []organization.ID{"auditor"}); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("stale member version admitted", err)
	}
	if got := fmt.Sprint(organization.MemberRolesUpdateOperationRequest{DynamicRoleIDs: []organization.ID{"secret-role"}}); strings.Contains(got, "secret-role") {
		t.Fatal("request formatting disclosed intent")
	}
}

func TestUpdateMemberRolesRequiresIndividualGrantDecisions(t *testing.T) {
	for _, denied := range []organization.Operation{organization.AssignDynamicRole, organization.RevokeDynamicRole} {
		s, a, _, owner, policy := policyFixtureConfig(t, organization.TeamConfig{}, organization.DomainConfig{}, memberRolesFixtureConfig())
		var actions []authorization.Action
		policy.beforeReturn = func() {
			actions = append(actions, policy.last.Request.Action)
			policy.outcome = authorization.Allow
			if policy.last.Request.Action == authorization.Action(denied) {
				policy.outcome = authorization.Deny
			}
		}
		if _, err := s.PrepareUpdateMemberRoles(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), []organization.ID{"auditor"}); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("role set admitted without the individual decision", denied, err)
		}
		if !slices.Contains(actions, authorization.Action(denied)) {
			t.Fatal("individual decision was not requested", denied, actions)
		}
	}
}

// Preparation alone is not enough: Execute repeats the individual decisions,
// so a grant withdrawn between preparation and execution denies the update.
func TestUpdateMemberRolesExecuteRepeatsIndividualGrantDecisions(t *testing.T) {
	for _, denied := range []organization.Operation{organization.AssignDynamicRole, organization.RevokeDynamicRole} {
		s, a, _, owner, policy := policyFixtureConfig(t, organization.TeamConfig{}, organization.DomainConfig{}, memberRolesFixtureConfig())
		c, err := s.PrepareUpdateMemberRoles(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), []organization.ID{"auditor"})
		if err != nil {
			t.Fatal(err)
		}
		policy.beforeReturn = func() {
			policy.outcome = authorization.Allow
			if policy.last.Request.Action == authorization.Action(denied) {
				policy.outcome = authorization.Deny
			}
		}
		executed := false
		_, err = s.Execute(t.Context(), c, outcomeOwner(func(organization.Command) (organization.StoreResult, error) {
			executed = true
			return organization.StoreResult{}, organization.ErrUnavailable
		}))
		if !errors.Is(err, organization.ErrForbidden) || executed {
			t.Fatal("Execute did not repeat the individual decision", denied, err)
		}
	}
}

func memberTeamsFixtureTeams() organization.TeamConfig {
	return organization.TeamConfig{Version: 1, MaximumTeams: 10, MaximumMembers: 100}
}

func TestUpdateMemberRolesAndTeamsFreezesSortedTeamSet(t *testing.T) {
	s, a, _, owner, policy := policyFixtureConfig(t, memberTeamsFixtureTeams(), organization.DomainConfig{}, memberRolesFixtureConfig())
	var actions []authorization.Action
	policy.beforeReturn = func() { actions = append(actions, policy.last.Request.Action) }
	c, err := s.PrepareUpdateMemberRolesAndTeams(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), []organization.ID{"auditor"}, []organization.ID{"support", "engineering"})
	if err != nil {
		t.Fatal(err)
	}
	x, _ := c.Input()
	if !x.MemberRoles.Teams || !reflect.DeepEqual(x.MemberRoles.TeamIDs, []organization.ID{"engineering", "support"}) || x.Binding.SchemaID != organization.MemberRolesCommandSchema {
		t.Fatal("team set was not frozen sorted", x.MemberRoles)
	}
	for _, want := range []organization.Operation{organization.AddTeamMember, organization.RemoveTeamMember} {
		if !slices.Contains(actions, authorization.Action(want)) {
			t.Fatal("individual team decision was not requested", want, actions)
		}
	}
	empty, err := s.PrepareUpdateMemberRolesAndTeams(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), nil, nil)
	if x, _ := empty.Input(); err != nil || !x.MemberRoles.Teams || x.MemberRoles.TeamIDs == nil || len(x.MemberRoles.TeamIDs) != 0 {
		t.Fatal("empty team set must still select clearing", err)
	}
	roles, err := s.PrepareUpdateMemberRoles(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), nil)
	if x, _ := roles.Input(); err != nil || x.MemberRoles.Teams || x.MemberRoles.TeamIDs != nil {
		t.Fatal("role-only update selected team replacement", err)
	}
}

func TestUpdateMemberRolesAndTeamsDeniesInvalidSetsAndTeamDecisions(t *testing.T) {
	tooMany := make([]organization.ID, organization.MaximumMemberTeams+1)
	for i := range tooMany {
		tooMany[i] = organization.ID(fmt.Sprintf("team-%02d", i))
	}
	for name, ids := range map[string][]organization.ID{"duplicate": {"engineering", "engineering"}, "unsafe": {"bad\nteam"}, "too-many": tooMany} {
		s, a, _, owner, _ := policyFixtureConfig(t, memberTeamsFixtureTeams(), organization.DomainConfig{}, memberRolesFixtureConfig())
		if _, err := s.PrepareUpdateMemberRolesAndTeams(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), nil, ids); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("invalid team set admitted", name, err)
		}
		if (organization.MemberRolesUpdateOperationRequest{ReplaceTeams: true, TeamIDs: ids}).Validate() == nil {
			t.Fatal("invalid team set passed request validation", name)
		}
	}
	if (organization.MemberRolesUpdateOperationRequest{TeamIDs: []organization.ID{"engineering"}}).Validate() == nil {
		t.Fatal("team IDs without ReplaceTeams passed validation")
	}
	s, a, _, owner, _ := policyFixtureConfig(t, organization.TeamConfig{}, organization.DomainConfig{}, memberRolesFixtureConfig())
	if _, err := s.PrepareUpdateMemberRolesAndTeams(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), nil, []organization.ID{"engineering"}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("team set admitted without teams", err)
	}
	for _, denied := range []organization.Operation{organization.AddTeamMember, organization.RemoveTeamMember} {
		s, a, _, owner, policy := policyFixtureConfig(t, memberTeamsFixtureTeams(), organization.DomainConfig{}, memberRolesFixtureConfig())
		policy.beforeReturn = func() {
			policy.outcome = authorization.Allow
			if policy.last.Request.Action == authorization.Action(denied) {
				policy.outcome = authorization.Deny
			}
		}
		if _, err := s.PrepareUpdateMemberRolesAndTeams(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), nil, []organization.ID{"engineering"}); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("team set admitted without the individual team decision", denied, err)
		}
	}
}

func TestUpdateMemberRolesAndTeamsExecuteRepeatsTeamDecisions(t *testing.T) {
	for _, denied := range []organization.Operation{organization.AddTeamMember, organization.RemoveTeamMember} {
		s, a, _, owner, policy := policyFixtureConfig(t, memberTeamsFixtureTeams(), organization.DomainConfig{}, memberRolesFixtureConfig())
		c, err := s.PrepareUpdateMemberRolesAndTeams(t.Context(), memberRequestWithRole(t, a, owner.view.Target.Role), nil, []organization.ID{"engineering"})
		if err != nil {
			t.Fatal(err)
		}
		policy.beforeReturn = func() {
			policy.outcome = authorization.Allow
			if policy.last.Request.Action == authorization.Action(denied) {
				policy.outcome = authorization.Deny
			}
		}
		executed := false
		_, err = s.Execute(t.Context(), c, outcomeOwner(func(organization.Command) (organization.StoreResult, error) {
			executed = true
			return organization.StoreResult{}, organization.ErrUnavailable
		}))
		if !errors.Is(err, organization.ErrForbidden) || executed {
			t.Fatal("Execute did not repeat the team decision", denied, err)
		}
	}
}
