package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ActiveTeamSelection is one exact current local membership snapshot. Its
// organization, team and membership versions are observations, not commit
// authority. It contains no authenticated external directory source claim.
type ActiveTeamSelection struct {
	Organization       organization.Organization
	OrganizationMember organization.Member
	Team               organization.Team
	TeamMember         organization.TeamMember
}

const activeTeamSelectionSQL = `SELECT o.organization_id,o.slug,o.name,o.version::text,
m.role,m.version::text,m.authorization_version::text,
t.team_id,t.name,t.version::text,tm.version::text,tm.organization_member_version::text
FROM organization.memberships m
JOIN organization.organizations o USING(tenant_id,organization_id)
JOIN organization.team_memberships tm USING(tenant_id,organization_id,user_id)
JOIN organization.teams t USING(tenant_id,organization_id,team_id)
WHERE m.tenant_id=$1 AND m.user_id=$2 AND tm.team_id=$3
AND m.state='active' AND o.state='active' AND tm.state='active'
AND tm.organization_member_version=m.version`

const scopedActiveTeamSelectionSQL = activeTeamSelectionSQL + ` AND m.organization_id=$4 LIMIT 2`

// Every lateral target is unique under the existing organization, team and
// membership primary keys. LIMIT 1 preserves that exact lookup while retaining
// the actor-membership-first boundary: a tenant-wide team-ID absence must not
// scan unrelated organizations before discovering the actor's current scopes.
const unscopedActiveTeamSelectionSQL = `SELECT own.organization_id,own.slug,own.organization_name,own.organization_version,
m.role,m.version::text,m.authorization_version::text,
own.team_id,own.team_name,own.team_version,own.team_member_version,own.organization_member_version
FROM organization.memberships m
JOIN LATERAL (
 SELECT o.organization_id,o.slug,o.name AS organization_name,o.version::text AS organization_version,
 t.team_id,t.name AS team_name,t.version::text AS team_version,
 tm.version::text AS team_member_version,tm.organization_member_version::text
 FROM organization.organizations o
 JOIN organization.teams t USING(tenant_id,organization_id)
 JOIN organization.team_memberships tm USING(tenant_id,organization_id,team_id)
 WHERE o.tenant_id=m.tenant_id AND o.organization_id=m.organization_id
 AND tm.user_id=m.user_id AND t.team_id=$3
 AND o.state='active' AND tm.state='active' AND tm.organization_member_version=m.version
 LIMIT 1
) own ON true
WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.state='active' LIMIT 2`

// ReadActiveTeamSelection resolves a requested team from the authenticated
// session's tenant/user and optional authoritative organization. A nonempty
// selectedOrganization is exact and never falls back. With no organization it
// requires one unique eligible organization for that team ID within the tenant.
// Absence, inactive or incompatible membership, and ambiguity return a zero
// result and ErrForbidden. Owners and administrators still need their own team
// membership. Empty team is invalid; clearing selection is not this lookup.
//
// This trusted persistence seam performs no session authentication and must not
// be exposed directly to HTTP. It observes only the native local membership
// owner, not directory-source grants. Reads borrow this primary pool, are
// bounded and uncached, and retain no locks. The session owner must bind these
// exact original scopes/versions and recheck them in the protected committing
// Work; a successful detached lookup grants no mutation authority.
func (r *Repository) ReadActiveTeamSelection(ctx context.Context, tenant identity.TenantID, user identity.UserID, selectedOrganization, team organization.ID) (ActiveTeamSelection, error) {
	if r == nil || r.pool == nil || ctx == nil || !scope(string(tenant)) || !scope(string(user)) || !scope(string(team)) {
		return ActiveTeamSelection{}, organization.ErrInvalidInput
	}
	if selectedOrganization != "" && !scope(string(selectedOrganization)) {
		return ActiveTeamSelection{}, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return ActiveTeamSelection{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	query := unscopedActiveTeamSelectionSQL
	args := []any{string(tenant), string(user), string(team)}
	if selectedOrganization != "" {
		query = scopedActiveTeamSelectionSQL
		args = append(args, string(selectedOrganization))
	}
	rows, err := r.pool.Raw().Query(ctx, query, args...)
	if err != nil {
		return ActiveTeamSelection{}, storageError(ctx, err)
	}
	defer rows.Close()
	var result ActiveTeamSelection
	found := false
	for rows.Next() {
		if found {
			return ActiveTeamSelection{}, organization.ErrForbidden
		}
		var orgID, slug, orgName, orgVersion, role, memberVersion, authorizationVersion string
		var teamID, teamName, teamVersion, teamMemberVersion, organizationMemberVersion string
		if err := rows.Scan(&orgID, &slug, &orgName, &orgVersion, &role, &memberVersion, &authorizationVersion,
			&teamID, &teamName, &teamVersion, &teamMemberVersion, &organizationMemberVersion); err != nil {
			return ActiveTeamSelection{}, storageError(ctx, err)
		}
		if !scope(orgID) || selectedOrganization != "" && orgID != string(selectedOrganization) || teamID != string(team) || !organization.Role(role).Valid() {
			return ActiveTeamSelection{}, organization.ErrUnavailable
		}
		result = ActiveTeamSelection{
			Organization:       organization.Organization{TenantID: tenant, ID: organization.ID(orgID), Slug: slug, Name: orgName, Active: true},
			OrganizationMember: organization.Member{TenantID: tenant, OrganizationID: organization.ID(orgID), UserID: user, Role: organization.Role(role), Active: true},
			Team:               organization.Team{TenantID: tenant, OrganizationID: organization.ID(orgID), ID: team, Name: teamName},
			TeamMember:         organization.TeamMember{TenantID: tenant, OrganizationID: organization.ID(orgID), TeamID: team, UserID: user, Active: true},
		}
		for _, version := range []struct {
			raw    string
			target *uint64
		}{
			{orgVersion, &result.Organization.Version},
			{memberVersion, &result.OrganizationMember.Version},
			{authorizationVersion, &result.OrganizationMember.AuthorizationVersion},
			{teamVersion, &result.Team.Version},
			{teamMemberVersion, &result.TeamMember.Version},
			{organizationMemberVersion, &result.TeamMember.OrganizationMemberVersion},
		} {
			if *version.target, err = positive(version.raw); err != nil {
				return ActiveTeamSelection{}, err
			}
		}
		if result.OrganizationMember.Version != result.TeamMember.OrganizationMemberVersion {
			return ActiveTeamSelection{}, organization.ErrUnavailable
		}
		found = true
	}
	if err := rows.Err(); err != nil {
		return ActiveTeamSelection{}, storageError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return ActiveTeamSelection{}, err
	}
	if !found {
		return ActiveTeamSelection{}, organization.ErrForbidden
	}
	return result, nil
}
