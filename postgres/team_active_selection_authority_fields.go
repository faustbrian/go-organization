package postgres

import (
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

const activeTeamSelectionAuthorityPrefix = "organization.active-team-authority."

// activeTeamSelectionAuthorityFields freezes only the local authority epochs
// consumed by RequireActiveTeamSelection. Presentation names are not authority.
// Incarnation compatibility is checked before mapping; the member epoch binds
// both memberships without a second independently mutable incarnation field.
// Exact zero is clear and carries no membership fields or usable authority.
func activeTeamSelectionAuthorityFields(observed ActiveTeamSelection) ([]identity.FeatureField, error) {
	if observed == (ActiveTeamSelection{}) {
		return nil, nil
	}
	if !validActiveTeamSelectionAuthority(observed) {
		return nil, organization.ErrInvalidInput
	}
	return []identity.FeatureField{
		number("active-team-authority.organization-version", observed.Organization.Version),
		text("active-team-authority.member-role", string(observed.OrganizationMember.Role)),
		number("active-team-authority.member-version", observed.OrganizationMember.Version),
		number("active-team-authority.member-authorization-version", observed.OrganizationMember.AuthorizationVersion),
		number("active-team-authority.team-version", observed.Team.Version),
		number("active-team-authority.team-member-version", observed.TeamMember.Version),
	}, nil
}

// decodeActiveTeamSelectionAuthority accepts only the closed local membership
// namespace beside the session owner's validated original fields. The supplied
// selection must exactly match that frozen session/tenant/generation and target;
// identities are reconstructed from it, never from a fresh detached observation.
// Other owners' valid fields are preserved and remain their responsibility.
// No current admission, expiry renewal, proof custody or I/O is performed.
func decodeActiveTeamSelectionAuthority(spec identity.FeatureCommandSpec, selection session.ActiveTeamSelection) (ActiveTeamSelection, error) {
	bad := func() (ActiveTeamSelection, error) { return ActiveTeamSelection{}, organization.ErrInvalidInput }
	if spec.Operation != session.TeamSelectionOperation() {
		return bad()
	}
	// This owner validates all typed fields, including duplicate names and
	// inactive union members, while preserving the original exclusive deadline.
	frozen, _, _, err := sessionpg.TeamSelectionFromFields(spec.Binding, spec.Fields)
	if err != nil {
		return bad()
	}
	original, err := frozen.Bindings()
	if err != nil || original.Selection != selection {
		return bad()
	}
	values := make(map[string]identity.FeatureValue, 6)
	for _, field := range spec.Fields {
		if field.Name == strings.TrimSuffix(activeTeamSelectionAuthorityPrefix, ".") {
			return bad()
		}
		if !strings.HasPrefix(field.Name, activeTeamSelectionAuthorityPrefix) {
			continue
		}
		switch field.Name {
		case activeTeamSelectionAuthorityPrefix + "organization-version",
			activeTeamSelectionAuthorityPrefix + "member-role",
			activeTeamSelectionAuthorityPrefix + "member-version",
			activeTeamSelectionAuthorityPrefix + "member-authorization-version",
			activeTeamSelectionAuthorityPrefix + "team-version",
			activeTeamSelectionAuthorityPrefix + "team-member-version":
			values[field.Name] = field.Value
		default:
			return bad()
		}
	}
	if selection.OrganizationID == "" && selection.TeamID == "" {
		if len(values) != 0 {
			return bad()
		}
		return ActiveTeamSelection{}, nil
	}
	if len(values) != 6 {
		return bad()
	}
	role := values[activeTeamSelectionAuthorityPrefix+"member-role"]
	if role.Kind != identity.FeatureText {
		return bad()
	}
	binding := spec.Binding
	orgID, teamID := organization.ID(selection.OrganizationID), organization.ID(selection.TeamID)
	expected := ActiveTeamSelection{
		Organization:       organization.Organization{TenantID: binding.TenantID, ID: orgID, Active: true},
		OrganizationMember: organization.Member{TenantID: binding.TenantID, OrganizationID: orgID, UserID: binding.UserID, Role: organization.Role(role.Text), Active: true},
		Team:               organization.Team{TenantID: binding.TenantID, OrganizationID: orgID, ID: teamID},
		TeamMember:         organization.TeamMember{TenantID: binding.TenantID, OrganizationID: orgID, TeamID: teamID, UserID: binding.UserID, Active: true},
	}
	for _, version := range []struct {
		name   string
		target *uint64
	}{
		{"organization-version", &expected.Organization.Version},
		{"member-version", &expected.OrganizationMember.Version},
		{"member-authorization-version", &expected.OrganizationMember.AuthorizationVersion},
		{"team-version", &expected.Team.Version},
		{"team-member-version", &expected.TeamMember.Version},
	} {
		value := values[activeTeamSelectionAuthorityPrefix+version.name]
		if value.Kind != identity.FeatureUint64 || value.Uint64 == 0 {
			return bad()
		}
		*version.target = value.Uint64
	}
	expected.TeamMember.OrganizationMemberVersion = expected.OrganizationMember.Version
	if !validActiveTeamSelectionAuthority(expected) {
		return bad()
	}
	return expected, nil
}
