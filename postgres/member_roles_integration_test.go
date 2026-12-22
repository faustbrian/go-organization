//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// memberRolesFixture has two custom roles, "reader" (document.read on one) and
// "writer" (document.write on one), and "member" directly bound to reader.
// The organization is at version 5 and the member at version 1.
func memberRolesFixture(t *testing.T, selected bool) (*orgFixture, *organizationpg.OperationService, organization.CreateDynamicRoleOperationRequest) {
	t.Helper()
	f := teamLifecycleOperationFixture(t, false)
	installDynamicRoleOperationSources(t, f, organizationpg.DynamicRoleMigrationSource{Version: 305}, organizationpg.TeamRoleBindingMigrationSource{Version: 306}, organizationpg.RoleBindingRevokeOperationLookupMigrationSource{Version: 324})
	f.dynamicRoles = customRoleConfig()
	f.dynamicRoles.TeamBindingsVersion = 1
	f.memberRoles = selected
	f.compose(t)
	s := slugNativeOperationService(t, f.service)
	reader := createRoleOperationRequest(t, f)
	if _, err := s.CreateDynamicRole(f.ctx, reader, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	writer := reader
	writer.IdempotencyKey = memberRolesKey(t, "original-writer-create")
	writer.RoleID, writer.Name, writer.OrganizationVersion = "writer", "Document writer", 3
	writer.Statements = []organization.RoleStatement{{PermissionID: "document-write", ResourceID: "one", Effect: authorization.Allow}}
	if _, err := s.CreateDynamicRole(f.ctx, writer, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	assign := organization.AssignDynamicRoleOperationRequest{Authentication: reader.Authentication, IdempotencyKey: memberRolesKey(t, "original-reader-assign"), OrganizationID: reader.OrganizationID, RoleID: "reader", UserID: "member", OrganizationVersion: 4, RoleVersion: 1, OrganizationMemberVersion: 1, CorrelationID: "original-reader-assign"}
	if _, err := s.AssignDynamicRole(f.ctx, assign, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	return f, s, reader
}

func memberRolesKey(t *testing.T, value string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func memberRolesRequest(t *testing.T, reader organization.CreateDynamicRoleOperationRequest, key string, user identity.UserID, role organization.Role, orgVersion, memberVersion uint64, ids ...organization.ID) organization.MemberRolesUpdateOperationRequest {
	t.Helper()
	return organization.MemberRolesUpdateOperationRequest{UpdateMemberOperationRequest: organization.UpdateMemberOperationRequest{Authentication: reader.Authentication, IdempotencyKey: memberRolesKey(t, key), OrganizationID: reader.OrganizationID, UserID: user, Role: role, OrganizationVersion: orgVersion, MemberVersion: memberVersion, CorrelationID: key}, DynamicRoleIDs: ids}
}

// memberRolesDecisions returns the member's current read and write decisions
// on document "one" at the given organization epoch.
func memberRolesDecisions(t *testing.T, f *orgFixture, s *organizationpg.OperationService, epoch uint64) (authorization.Outcome, authorization.Outcome) {
	t.Helper()
	var out [2]authorization.Outcome
	for i, action := range []string{"document.read", "document.write"} {
		d, err := s.CheckPermission(f.ctx, organization.PermissionCheckRequest{Authentication: f.auth("org-test-basic", "member"), OrganizationID: metadataOrganization, OrganizationVersion: epoch, Action: authorization.Action(action), ResourceType: "document", ResourceID: "one", CorrelationID: "member-roles-check"})
		if err != nil {
			t.Fatal("member permission check", action, err)
		}
		out[i] = d.Outcome
	}
	return out[0], out[1]
}

func memberRolesVersions(t *testing.T, f *orgFixture, user string) (organization, member uint64) {
	t.Helper()
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT o.version::text::numeric::bigint,m.version::text::numeric::bigint FROM organization.organizations o JOIN organization.memberships m USING(tenant_id,organization_id) WHERE o.organization_id=$1 AND m.user_id=$2`, string(metadataOrganization), user).Scan(&organization, &member); err != nil {
		t.Fatal(err)
	}
	return organization, member
}

func TestMemberRolesReplaceCustomRolesAtMemberEpoch(t *testing.T) {
	f, s, reader := memberRolesFixture(t, true)
	if read, write := memberRolesDecisions(t, f, s, 5); read != authorization.Allow || write != authorization.Deny {
		t.Fatal("fixture direct reader binding", read, write)
	}
	// The static role is unchanged: the set alone replaces reader with writer.
	r := memberRolesRequest(t, reader, "replace-with-writer", "member", organization.RoleMember, 5, 1, "writer")
	replaced, err := s.UpdateMemberRoles(f.ctx, r, "127.0.0.1")
	if err != nil || replaced.Receipt.Outcome != identity.CommitOutcomeCommitted || replaced.Receipt.Feature == nil || replaced.Receipt.Feature.BeforeVersion != 5 || replaced.Receipt.Feature.AfterVersion != 6 || replaced.Receipt.Binding.SchemaID != organization.MemberRolesCommandSchema {
		t.Fatal("role set replacement", err)
	}
	if read, write := memberRolesDecisions(t, f, s, 6); read != authorization.Deny || write != authorization.Allow {
		t.Fatal("replaced roles are not exactly the set", read, write)
	}
	var readerState, writerState string
	var readerVersion, writerMember int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT state FROM organization.role_bindings WHERE role_id='reader' AND user_id='member'),
 (SELECT version::text::numeric::bigint FROM organization.role_bindings WHERE role_id='reader' AND user_id='member'),
 (SELECT state FROM organization.role_bindings WHERE role_id='writer' AND user_id='member'),
 (SELECT organization_member_version::text::numeric::bigint FROM organization.role_bindings WHERE role_id='writer' AND user_id='member')`).Scan(&readerState, &readerVersion, &writerState, &writerMember); err != nil || readerState != "removed" || readerVersion != 2 || writerState != "active" || writerMember != 1 {
		t.Fatal("binding rows after replacement", readerState, readerVersion, writerState, writerMember, err)
	}
	if _, member := memberRolesVersions(t, f, "member"); member != 1 {
		t.Fatal("set-only update started a new member epoch", member)
	}
	if out, err := s.UpdateMemberRoles(f.ctx, r, "127.0.0.1"); err != nil || !reflect.DeepEqual(out, replaced) {
		t.Fatal("original key retry changed the outcome", err)
	}
	if out, err := s.RecoverOperation(f.ctx, organization.OperationRecoveryRequest{Authentication: r.Authentication, Binding: replaced.Receipt.Binding}); err != nil || !reflect.DeepEqual(out, replaced) {
		t.Fatal("original recovery differs", err)
	}
	other := r
	other.DynamicRoleIDs = []organization.ID{"reader"}
	if out, err := s.UpdateMemberRoles(f.ctx, other, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("same key with another role set executed", err)
	}
	// A static-role change keeps the chosen custom roles instead of ending them.
	promote := memberRolesRequest(t, reader, "promote-with-both", "member", organization.RoleAdministrator, 6, 1, "writer", "reader")
	if out, err := s.UpdateMemberRoles(f.ctx, promote, "127.0.0.1"); err != nil || out.Receipt.Feature.AfterVersion != 7 {
		t.Fatal("static change with role set", err)
	}
	if read, write := memberRolesDecisions(t, f, s, 7); read != authorization.Allow || write != authorization.Allow {
		t.Fatal("static change dropped the role set", read, write)
	}
	if _, member := memberRolesVersions(t, f, "member"); member != 2 {
		t.Fatal("static change kept the member epoch", member)
	}
	// An empty set ends every direct custom role.
	clear := memberRolesRequest(t, reader, "clear-roles", "member", organization.RoleAdministrator, 7, 2)
	if out, err := s.UpdateMemberRoles(f.ctx, clear, "127.0.0.1"); err != nil || out.Receipt.Feature.AfterVersion != 8 {
		t.Fatal("empty role set", err)
	}
	if read, write := memberRolesDecisions(t, f, s, 8); read != authorization.Deny || write != authorization.Deny {
		t.Fatal("empty set kept a custom role", read, write)
	}
	// The last owner may change its own custom roles while staying owner.
	self := memberRolesRequest(t, reader, "owner-own-roles", "owner", organization.RoleOwner, 8, 1, "reader")
	if out, err := s.UpdateMemberRoles(f.ctx, self, "127.0.0.1"); err != nil || out.Receipt.Feature.AfterVersion != 9 {
		t.Fatal("last owner role set", err)
	}
}

func TestMemberRolesDenyUnknownRoleStaleVersionAndPlainMember(t *testing.T) {
	f, s, reader := memberRolesFixture(t, true)
	for _, tc := range []struct {
		name string
		r    organization.MemberRolesUpdateOperationRequest
		want error
	}{
		{"unknown-role", memberRolesRequest(t, reader, "unknown-role", "member", organization.RoleMember, 5, 1, "ghost"), organization.ErrConflict},
		{"stale-member", memberRolesRequest(t, reader, "stale-member", "member", organization.RoleMember, 5, 2, "writer"), organization.ErrConflict},
		{"stale-organization", memberRolesRequest(t, reader, "stale-organization", "member", organization.RoleMember, 4, 1, "writer"), organization.ErrConflict},
	} {
		if out, err := s.UpdateMemberRoles(f.ctx, tc.r, "127.0.0.1"); !errors.Is(err, tc.want) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("denied role set update", tc.name, err)
		}
	}
	// A direct binding that cannot be ended (already at the maximum version)
	// fails the update closed instead of granting outside the set.
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.role_bindings SET version=18446744073709551615 WHERE role_id='reader' AND user_id='member'`); err != nil {
		t.Fatal(err)
	}
	if out, err := s.UpdateMemberRoles(f.ctx, memberRolesRequest(t, reader, "unendable-binding", "member", organization.RoleMember, 5, 1, "writer"), "127.0.0.1"); !errors.Is(err, organization.ErrConflict) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("role set left a binding outside the set granting", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.role_bindings SET version=1 WHERE role_id='reader' AND user_id='member'`); err != nil {
		t.Fatal(err)
	}
	plain := memberRolesRequest(t, reader, "plain-member", "owner", organization.RoleOwner, 5, 1, "writer")
	plain.Authentication = f.auth("org-test-basic", "member")
	if out, err := s.UpdateMemberRoles(f.ctx, plain, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("plain member replaced roles", err)
	}
	if version, member := memberRolesVersions(t, f, "member"); version != 5 || member != 1 {
		t.Fatal("denied updates changed state", version, member)
	}
	if read, write := memberRolesDecisions(t, f, s, 5); read != authorization.Allow || write != authorization.Deny {
		t.Fatal("denied updates changed roles", read, write)
	}
}

func TestMemberRolesRequireSelection(t *testing.T) {
	f, s, reader := memberRolesFixture(t, false)
	if _, err := s.UpdateMemberRoles(f.ctx, memberRolesRequest(t, reader, "unselected", "member", organization.RoleMember, 5, 1, "writer"), "127.0.0.1"); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("unselected role set admitted", err)
	}
}

// memberRolesGrantPolicy denies only the organization-level grant or end of a
// direct custom role, the decisions the individual operations require.
type memberRolesGrantPolicy struct{ deny organization.Operation }

func (p memberRolesGrantPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == authorization.Action(p.deny) && c.Request.Resource.Type == "organization" {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, ctx.Err()
	}
	return (fixturePolicy{}).Decide(ctx, c)
}

func TestMemberRolesRequireIndividualGrantAuthorityAndOrganizationRoles(t *testing.T) {
	f, s, reader := memberRolesFixture(t, true)
	for _, denied := range []organization.Operation{organization.AssignDynamicRole, organization.RevokeDynamicRole} {
		facade := leaveOperationPolicyFacade(t, f, memberRolesGrantPolicy{deny: denied}, nil)
		r := memberRolesRequest(t, reader, "denied-"+string(denied), "member", organization.RoleMember, 5, 1, "writer")
		if out, err := facade.UpdateMemberRoles(f.ctx, r, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("role set bypassed the individual grant decision", denied, err)
		}
	}
	// A role of another organization in the same tenant is not a role here.
	other, err := f.service.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: reader.Authentication, CommandID: commandID(t), ID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", Slug: "other", Name: "Other", CorrelationID: "member-roles-other"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if r, err := f.service.Execute(f.ctx, other); err != nil || r.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("second organization", err)
	}
	foreign := reader
	foreign.IdempotencyKey = memberRolesKey(t, "foreign-role-create")
	foreign.OrganizationID, foreign.RoleID, foreign.OrganizationVersion = "01ARZ3NDEKTSV4RRFFQ69G5FAW", "foreign", 1
	if _, err := s.CreateDynamicRole(f.ctx, foreign, "127.0.0.1"); err != nil {
		t.Fatal("foreign organization role", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.custom_roles SET state='deleted',version=version+1 WHERE organization_id=$1 AND role_id='writer'`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	tooMany := make([]organization.ID, organization.MaximumMemberDynamicRoles+1)
	for i := range tooMany {
		tooMany[i] = organization.ID(fmt.Sprintf("role-%02d", i))
	}
	for _, tc := range []struct {
		name string
		ids  []organization.ID
		want error
	}{
		{"foreign-organization-role", []organization.ID{"foreign"}, organization.ErrConflict},
		{"inactive-role", []organization.ID{"writer"}, organization.ErrConflict},
		{"duplicate", []organization.ID{"reader", "reader"}, organization.ErrInvalidInput},
		{"too-many", tooMany, organization.ErrInvalidInput},
	} {
		r := memberRolesRequest(t, reader, "invalid-"+tc.name, "member", organization.RoleMember, 5, 1, tc.ids...)
		if out, err := s.UpdateMemberRoles(f.ctx, r, "127.0.0.1"); !errors.Is(err, tc.want) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("invalid role set admitted", tc.name, err)
		}
	}
	if version, member := memberRolesVersions(t, f, "member"); version != 5 || member != 1 {
		t.Fatal("denied role sets changed state", version, member)
	}
	// A plain member cannot use a role set to make anyone an owner.
	promote := memberRolesRequest(t, reader, "member-grants-owner", "member", organization.RoleOwner, 5, 1, "reader")
	promote.Authentication = f.auth("org-test-basic", "member")
	if out, err := s.UpdateMemberRoles(f.ctx, promote, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("non-owner granted ownership through a role set", err)
	}
}

// A set-only update keeps the member epoch, so a team-derived role and a
// provider-owned grant keep granting; a static-role change starts a new epoch
// and ends both, as documented for static transitions.
func TestMemberRolesSetOnlyKeepsTeamAndProviderGrants(t *testing.T) {
	f, s, reader := memberRolesFixture(t, true)
	owner := reader.Authentication
	p, err := f.service.PrepareCreateTeam(f.ctx, organization.CreateTeamRequest{Authentication: owner, CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: 5, TeamID: "engineering", Name: "Engineering", CorrelationID: "member-roles-team"}, "127.0.0.1")
	commitRole(t, f, p, err)
	p, err = f.service.PrepareAddTeamMember(f.ctx, organization.TeamMemberRequest{Authentication: owner, CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: 6, TeamID: "engineering", TeamVersion: 1, UserID: "member", OrganizationMemberVersion: 1, CorrelationID: "member-roles-team"}, "127.0.0.1")
	commitRole(t, f, p, err)
	v := teamRoleSnapshot(t, f, organization.DynamicRoleReadRequest{Authentication: owner, OrganizationID: metadataOrganization, RoleID: "writer", TargetTeamID: "engineering", CorrelationID: "member-roles-team-writer"})
	if v.Organization.Version != 7 {
		t.Fatal("team setup epoch", v.Organization.Version)
	}
	team := organization.AssignTeamDynamicRoleOperationRequest{Authentication: owner, IdempotencyKey: memberRolesKey(t, "team-writer"), OrganizationID: metadataOrganization, RoleID: "writer", TeamID: "engineering", OrganizationVersion: v.Organization.Version, RoleVersion: v.DynamicRole.Version, TeamVersion: v.Team.Version, BindingVersion: v.TeamRoleBinding.Version, CorrelationID: "member-roles-team-writer"}
	if _, err := s.AssignTeamDynamicRole(f.ctx, team, "127.0.0.1"); err != nil {
		t.Fatal("team role assignment", err)
	}
	installProviderRoleGrantSchema(t, f)
	seedProviderRoleGrant(t, f, "provider-a", []string{"reader"})
	repo, err := organizationpg.NewRepositoryWithProviderRoleGrants(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	selected, err := organization.NewService(f.sessions, repo, fixturePolicy{}, f.configuration.Core)
	if err != nil {
		t.Fatal(err)
	}
	decisions := func(epoch uint64) (authorization.Outcome, authorization.Outcome) {
		t.Helper()
		var out [2]authorization.Outcome
		for i, action := range []string{"document.read", "document.write"} {
			d, err := selected.CheckPermission(f.ctx, organization.PermissionCheckRequest{Authentication: f.auth("org-test-basic", "member"), OrganizationID: metadataOrganization, OrganizationVersion: epoch, Action: authorization.Action(action), ResourceType: "document", ResourceID: "one", CorrelationID: "member-roles-grants"})
			if err != nil {
				t.Fatal("permission", action, err)
			}
			out[i] = d.Outcome
		}
		return out[0], out[1]
	}
	// The empty set ends the direct reader binding; read now comes only from
	// the provider grant and write only from the team.
	setOnly := memberRolesRequest(t, reader, "set-only-clear", "member", organization.RoleMember, 8, 1)
	if out, err := s.UpdateMemberRoles(f.ctx, setOnly, "127.0.0.1"); err != nil || out.Receipt.Feature.AfterVersion != 9 {
		t.Fatal("set-only update", err)
	}
	if read, write := decisions(9); read != authorization.Allow || write != authorization.Allow {
		t.Fatal("set-only update ended team or provider grants", read, write)
	}
	promote := memberRolesRequest(t, reader, "static-change-clear", "member", organization.RoleAdministrator, 9, 1)
	if out, err := s.UpdateMemberRoles(f.ctx, promote, "127.0.0.1"); err != nil || out.Receipt.Feature.AfterVersion != 10 {
		t.Fatal("static change", err)
	}
	if read, write := decisions(10); read != authorization.Deny || write != authorization.Deny {
		t.Fatal("static change kept epoch-bound team or provider grants", read, write)
	}
}

func memberTeamsCreate(t *testing.T, f *orgFixture, owner organization.Authentication, team organization.ID, epoch uint64) {
	t.Helper()
	p, err := f.service.PrepareCreateTeam(f.ctx, organization.CreateTeamRequest{Authentication: owner, CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: epoch, TeamID: team, Name: "Team " + string(team), CorrelationID: "member-teams"}, "127.0.0.1")
	commitRole(t, f, p, err)
}

// memberTeams returns the member's active team IDs at its current epoch.
func memberTeams(t *testing.T, f *orgFixture) []string {
	t.Helper()
	rows, err := f.pool.Raw().Query(f.ctx, `SELECT tm.team_id FROM organization.team_memberships tm JOIN organization.memberships m USING(tenant_id,organization_id,user_id)
 WHERE tm.organization_id=$1 AND tm.user_id='member' AND tm.state='active' AND tm.organization_member_version=m.version ORDER BY tm.team_id`, string(metadataOrganization))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var team string
		if err := rows.Scan(&team); err != nil {
			t.Fatal(err)
		}
		out = append(out, team)
	}
	return out
}

func TestMemberRolesReplaceTeamSetAtMemberEpoch(t *testing.T) {
	f, s, reader := memberRolesFixture(t, true)
	owner := reader.Authentication
	memberTeamsCreate(t, f, owner, "engineering", 5)
	memberTeamsCreate(t, f, owner, "support", 6)
	p, err := f.service.PrepareAddTeamMember(f.ctx, organization.TeamMemberRequest{Authentication: owner, CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: 7, TeamID: "engineering", TeamVersion: 1, UserID: "member", OrganizationMemberVersion: 1, CorrelationID: "member-teams"}, "127.0.0.1")
	commitRole(t, f, p, err)
	v := teamRoleSnapshot(t, f, organization.DynamicRoleReadRequest{Authentication: owner, OrganizationID: metadataOrganization, RoleID: "writer", TargetTeamID: "support", CorrelationID: "member-teams"})
	if _, err := s.AssignTeamDynamicRole(f.ctx, organization.AssignTeamDynamicRoleOperationRequest{Authentication: owner, IdempotencyKey: memberRolesKey(t, "support-writer"), OrganizationID: metadataOrganization, RoleID: "writer", TeamID: "support", OrganizationVersion: v.Organization.Version, RoleVersion: v.DynamicRole.Version, TeamVersion: v.Team.Version, BindingVersion: v.TeamRoleBinding.Version, CorrelationID: "member-teams"}, "127.0.0.1"); err != nil {
		t.Fatal("team role assignment", err)
	}
	if got := memberTeams(t, f); !reflect.DeepEqual(got, []string{"engineering"}) {
		t.Fatal("fixture teams", got)
	}
	if _, write := memberRolesDecisions(t, f, s, 9); write != authorization.Deny {
		t.Fatal("fixture write via engineering", write)
	}
	// Set-only: move the member from engineering to support.
	r := memberRolesRequest(t, reader, "move-to-support", "member", organization.RoleMember, 9, 1, "reader")
	r.ReplaceTeams, r.TeamIDs = true, []organization.ID{"support"}
	moved, err := s.UpdateMemberRoles(f.ctx, r, "127.0.0.1")
	if err != nil || moved.Receipt.Feature.AfterVersion != 10 {
		t.Fatal("team set replacement", err)
	}
	if got := memberTeams(t, f); !reflect.DeepEqual(got, []string{"support"}) {
		t.Fatal("member is not in exactly the team set", got)
	}
	if read, write := memberRolesDecisions(t, f, s, 10); read != authorization.Allow || write != authorization.Allow {
		t.Fatal("team-derived role after replacement", read, write)
	}
	var engineering, support int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT version::text::numeric::bigint FROM organization.teams WHERE team_id='engineering'),(SELECT version::text::numeric::bigint FROM organization.teams WHERE team_id='support')`).Scan(&engineering, &support); err != nil || engineering != 3 || support != 3 {
		t.Fatal("changed teams did not advance their versions", engineering, support, err)
	}
	if out, err := s.UpdateMemberRoles(f.ctx, r, "127.0.0.1"); err != nil || !reflect.DeepEqual(out, moved) {
		t.Fatal("original key retry changed the outcome", err)
	}
	other := r
	other.TeamIDs = []organization.ID{"engineering"}
	if _, err := s.UpdateMemberRoles(f.ctx, other, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("same key with another team set executed", err)
	}
	if out, err := s.RecoverOperation(f.ctx, organization.OperationRecoveryRequest{Authentication: r.Authentication, Binding: moved.Receipt.Binding}); err != nil || !reflect.DeepEqual(out, moved) {
		t.Fatal("original recovery differs", err)
	}
	ghost := memberRolesRequest(t, reader, "ghost-team", "member", organization.RoleMember, 10, 1, "reader")
	ghost.ReplaceTeams, ghost.TeamIDs = true, []organization.ID{"ghost"}
	if out, err := s.UpdateMemberRoles(f.ctx, ghost, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("unknown team admitted", err)
	}
	for _, denied := range []organization.Operation{organization.AddTeamMember, organization.RemoveTeamMember} {
		facade := leaveOperationPolicyFacade(t, f, memberRolesGrantPolicy{deny: denied}, nil)
		d := memberRolesRequest(t, reader, "team-denied-"+string(denied), "member", organization.RoleMember, 10, 1, "reader")
		d.ReplaceTeams, d.TeamIDs = true, []organization.ID{"engineering"}
		if out, err := facade.UpdateMemberRoles(f.ctx, d, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("team set bypassed the individual team decision", denied, err)
		}
	}
	// A static-role change places the member in the listed teams at its new epoch.
	promote := memberRolesRequest(t, reader, "promote-engineering", "member", organization.RoleAdministrator, 10, 1)
	promote.ReplaceTeams, promote.TeamIDs = true, []organization.ID{"engineering"}
	if out, err := s.UpdateMemberRoles(f.ctx, promote, "127.0.0.1"); err != nil || out.Receipt.Feature.AfterVersion != 11 {
		t.Fatal("static change with team set", err)
	}
	if got := memberTeams(t, f); !reflect.DeepEqual(got, []string{"engineering"}) {
		t.Fatal("static change team set", got)
	}
	clear := memberRolesRequest(t, reader, "clear-teams", "member", organization.RoleAdministrator, 11, 2)
	clear.ReplaceTeams = true
	if out, err := s.UpdateMemberRoles(f.ctx, clear, "127.0.0.1"); err != nil || out.Receipt.Feature.AfterVersion != 12 {
		t.Fatal("empty team set", err)
	}
	if got := memberTeams(t, f); len(got) != 0 {
		t.Fatal("empty team set kept a membership", got)
	}
}

func TestMemberRolesTeamSetLimitsDeletedAndForeignTeams(t *testing.T) {
	f, s, reader := memberRolesFixture(t, true)
	owner := reader.Authentication
	memberTeamsCreate(t, f, owner, "engineering", 5)
	memberTeamsCreate(t, f, owner, "support", 6)
	for _, add := range []struct {
		team, user string
		epoch      uint64
	}{{"engineering", "member", 7}, {"support", "owner", 8}} {
		p, err := f.service.PrepareAddTeamMember(f.ctx, organization.TeamMemberRequest{Authentication: owner, CommandID: commandID(t), OrganizationID: metadataOrganization, OrganizationVersion: add.epoch, TeamID: organization.ID(add.team), TeamVersion: 1, UserID: identity.UserID(add.user), OrganizationMemberVersion: 1, CorrelationID: "member-teams-limits"}, "127.0.0.1")
		commitRole(t, f, p, err)
	}
	teamVersion := func(team string) int64 {
		t.Helper()
		var v int64
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text::numeric::bigint FROM organization.teams WHERE team_id=$1`, team).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	// The fixture admits one member per team: support is full.
	full := memberRolesRequest(t, reader, "full-support", "member", organization.RoleMember, 9, 1, "reader")
	full.ReplaceTeams, full.TeamIDs = true, []organization.ID{"support"}
	before := teamVersion("support")
	if out, err := s.UpdateMemberRoles(f.ctx, full, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("full team admitted the member", err)
	}
	var supportRows int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.team_memberships WHERE team_id='support' AND user_id='member'`).Scan(&supportRows); err != nil || supportRows != 0 || teamVersion("support") != before {
		t.Fatal("full team changed", supportRows, err)
	}
	if version, _ := memberRolesVersions(t, f, "member"); version != 9 {
		t.Fatal("full team advanced the organization", version)
	}
	// Delete engineering; its retained membership row must not be rewritten.
	p, err := f.service.PrepareDeleteTeam(f.ctx, organization.DeleteTeamRequest{Authentication: owner, CommandID: commandID(t), OrganizationID: metadataOrganization, TeamID: "engineering", OrganizationVersion: 9, TeamVersion: 2, CorrelationID: "member-teams-delete"}, "127.0.0.1")
	commitRole(t, f, p, err)
	other, err := f.service.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: owner, CommandID: commandID(t), ID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", Slug: "other", Name: "Other", CorrelationID: "member-teams-other"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if r, err := f.service.Execute(f.ctx, other); err != nil || r.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("second organization", err)
	}
	p, err = f.service.PrepareCreateTeam(f.ctx, organization.CreateTeamRequest{Authentication: owner, CommandID: commandID(t), OrganizationID: "01ARZ3NDEKTSV4RRFFQ69G5FAW", OrganizationVersion: 1, TeamID: "foreign-team", Name: "Foreign", CorrelationID: "member-teams-other"}, "127.0.0.1")
	commitRole(t, f, p, err)
	for _, tc := range []struct{ name, team string }{{"deleted-team", "engineering"}, {"foreign-organization-team", "foreign-team"}} {
		r := memberRolesRequest(t, reader, "invalid-"+tc.name, "member", organization.RoleMember, 10, 1, "reader")
		r.ReplaceTeams, r.TeamIDs = true, []organization.ID{organization.ID(tc.team)}
		if out, err := s.UpdateMemberRoles(f.ctx, r, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("team outside the organization's existing teams admitted", tc.name, err)
		}
	}
	clear := memberRolesRequest(t, reader, "clear-after-delete", "member", organization.RoleMember, 10, 1, "reader")
	clear.ReplaceTeams = true
	if out, err := s.UpdateMemberRoles(f.ctx, clear, "127.0.0.1"); err != nil || out.Receipt.Feature.AfterVersion != 11 {
		t.Fatal("team set clear beside a deleted team", err)
	}
	var state string
	var version int64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,version::text::numeric::bigint FROM organization.team_memberships WHERE team_id='engineering' AND user_id='member'`).Scan(&state, &version); err != nil || state != "active" || version != 1 {
		t.Fatal("deleted team's retained membership was rewritten", state, version, err)
	}
}
