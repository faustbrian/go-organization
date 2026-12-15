package postgres

import (
	"context"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

const lockActiveTeamSelectionOrganizationSQL = `SELECT version::text
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='active' FOR SHARE`

const lockActiveTeamSelectionMemberSQL = `SELECT role,version::text,authorization_version::text
FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' FOR SHARE`

const lockActiveTeamSelectionTeamSQL = `SELECT version::text
FROM organization.teams WHERE tenant_id=$1 AND organization_id=$2 AND team_id=$3 FOR SHARE`

const lockActiveTeamSelectionTeamMemberSQL = `SELECT version::text,organization_member_version::text
FROM organization.team_memberships WHERE tenant_id=$1 AND organization_id=$2 AND team_id=$3 AND user_id=$4 AND state='active' FOR SHARE`

func activeTeamSelectionWorkOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.team.active-set", SchemaID: "organization-active-team-selection", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validActiveTeamSelectionAuthority(e ActiveTeamSelection) bool {
	o, member, team, teamMember := e.Organization, e.OrganizationMember, e.Team, e.TeamMember
	if !scope(string(o.TenantID)) || !scope(string(o.ID)) || !o.Active || o.Version == 0 {
		return false
	}
	if member.TenantID != o.TenantID || member.OrganizationID != o.ID || !scope(string(member.UserID)) ||
		!member.Active || !member.Role.Valid() || member.Version == 0 || member.AuthorizationVersion == 0 {
		return false
	}
	if team.TenantID != o.TenantID || team.OrganizationID != o.ID || !scope(string(team.ID)) || team.Version == 0 {
		return false
	}
	return teamMember.TenantID == o.TenantID && teamMember.OrganizationID == o.ID && teamMember.TeamID == team.ID &&
		teamMember.UserID == member.UserID && teamMember.Active && teamMember.Version > 0 && teamMember.OrganizationMemberVersion == member.Version
}

func requireActiveTeamSelectionWorkScope(binding identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, spec identity.FeatureCommandSpec, expected ActiveTeamSelection) error {
	op := activeTeamSelectionWorkOperation()
	descriptor := kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
	if registration.Contributor != descriptor || registration.Operation != op || spec.Operation != op || spec.Binding != binding ||
		binding.ValidateFor(op) != nil || binding.TenantID != expected.Organization.TenantID || binding.UserID != expected.OrganizationMember.UserID ||
		binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) ||
		lifecycle.EventType != "session.team_selection_changed.v1" || op.ValidateRecordVersions(lifecycle.BeforeVersion, lifecycle.AfterVersion) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// RequireActiveTeamSelection retains the exact original local organization,
// member, live team and team-member facts during the registered organization
// participant's synchronous ApplyFeature or CheckFeatureCommit callback. Both
// phases require the original opaque command, not a reconstruction. The caller
// must decode expected from that immutable command and propagate every failure.
// This function does not bind membership fields, authenticate a session, own a
// transaction, select a fallback, clear a preference or authorize directory
// grants. The session effect separately fences the exact session record/user.
//
// Call after the session owner's locks. Separate SHARE reads retain the native
// team.go mutation order: organization, actor membership and its scoped policy,
// then live team and own team membership. They prevent ordinary native writers
// from changing those facts through commit; no detached pool read or new tenant
// mutex is used. Missing/changed authority denies without manager exemptions.
// Existing Work bounds and the earlier caller deadline remain controlling.
func (r *Repository) RequireActiveTeamSelection(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, expected ActiveTeamSelection) error {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !validActiveTeamSelectionAuthority(expected) {
		return organization.ErrInvalidInput
	}
	if _, final := owner.(kernel.FeatureCommitContributor); !final {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	spec, feature := command.Feature()
	if err != nil || !feature {
		return identity.ForbiddenError{}
	}
	if err := requireActiveTeamSelectionWorkScope(binding, registration, lifecycle, spec, expected); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	tenant, org, user, team := string(expected.Organization.TenantID), string(expected.Organization.ID), string(expected.OrganizationMember.UserID), string(expected.Team.ID)
	var version string
	rows, err := w.Query(ctx, lockActiveTeamSelectionOrganizationSQL, tenant, org)
	if err := one(rows, err, &version); err != nil {
		return err
	}
	if version != strconv.FormatUint(expected.Organization.Version, 10) {
		return identity.ForbiddenError{}
	}
	var role, memberVersion, authorizationVersion string
	rows, err = w.Query(ctx, lockActiveTeamSelectionMemberSQL, tenant, org, user)
	if err := one(rows, err, &role, &memberVersion, &authorizationVersion); err != nil {
		return err
	}
	member := expected.OrganizationMember
	if role != string(member.Role) || memberVersion != strconv.FormatUint(member.Version, 10) || authorizationVersion != strconv.FormatUint(member.AuthorizationVersion, 10) {
		return identity.ForbiddenError{}
	}
	scoped, err := OrganizationAuthorityScope(member.TenantID, member.OrganizationID, member.UserID)
	if err != nil {
		return err
	}
	if err := authority.RequireAuthority(ctx, w, scoped, member.AuthorizationVersion, r.maximum); err != nil {
		return authorityError(err)
	}
	rows, err = w.Query(ctx, lockActiveTeamSelectionTeamSQL, tenant, org, team)
	if err := one(rows, err, &version); err != nil {
		return err
	}
	if version != strconv.FormatUint(expected.Team.Version, 10) {
		return identity.ForbiddenError{}
	}
	rows, err = w.Query(ctx, lockActiveTeamSelectionTeamMemberSQL, tenant, org, team, user)
	if err := one(rows, err, &version, &memberVersion); err != nil {
		return err
	}
	if version != strconv.FormatUint(expected.TeamMember.Version, 10) || memberVersion != strconv.FormatUint(expected.TeamMember.OrganizationMemberVersion, 10) {
		return identity.ForbiddenError{}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}
