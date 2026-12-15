package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func activeTeamSelectionAuthoritySnapshot() ActiveTeamSelection {
	return ActiveTeamSelection{
		Organization:       organization.Organization{TenantID: "tenant", ID: "organization", Version: 3, Active: true},
		OrganizationMember: organization.Member{TenantID: "tenant", OrganizationID: "organization", UserID: "user", Role: organization.RoleMember, Version: 5, AuthorizationVersion: 7, Active: true},
		Team:               organization.Team{TenantID: "tenant", OrganizationID: "organization", ID: "team", Version: 11},
		TeamMember:         organization.TeamMember{TenantID: "tenant", OrganizationID: "organization", TeamID: "team", UserID: "user", Version: 13, OrganizationMemberVersion: 5, Active: true},
	}
}

func TestActiveTeamSelectionAuthorityRequiresCompleteScopedIncarnation(t *testing.T) {
	if !validActiveTeamSelectionAuthority(activeTeamSelectionAuthoritySnapshot()) {
		t.Fatal("complete current native snapshot rejected")
	}
	for _, tc := range []struct {
		name string
		edit func(*ActiveTeamSelection)
	}{
		{"inactive-organization", func(e *ActiveTeamSelection) { e.Organization.Active = false }},
		{"zero-organization-version", func(e *ActiveTeamSelection) { e.Organization.Version = 0 }},
		{"noncanonical-organization", func(e *ActiveTeamSelection) { e.Organization.ID = "bad organization" }},
		{"member-other-tenant", func(e *ActiveTeamSelection) { e.OrganizationMember.TenantID = "other" }},
		{"member-other-organization", func(e *ActiveTeamSelection) { e.OrganizationMember.OrganizationID = "other" }},
		{"inactive-member", func(e *ActiveTeamSelection) { e.OrganizationMember.Active = false }},
		{"zero-member-version", func(e *ActiveTeamSelection) { e.OrganizationMember.Version = 0 }},
		{"zero-authorization-version", func(e *ActiveTeamSelection) { e.OrganizationMember.AuthorizationVersion = 0 }},
		{"unknown-member-role", func(e *ActiveTeamSelection) { e.OrganizationMember.Role = "unknown" }},
		{"team-other-organization", func(e *ActiveTeamSelection) { e.Team.OrganizationID = "other" }},
		{"team-other-tenant", func(e *ActiveTeamSelection) { e.Team.TenantID = "other" }},
		{"zero-team-version", func(e *ActiveTeamSelection) { e.Team.Version = 0 }},
		{"empty-team", func(e *ActiveTeamSelection) { e.Team.ID = "" }},
		{"inactive-team-member", func(e *ActiveTeamSelection) { e.TeamMember.Active = false }},
		{"zero-team-member-version", func(e *ActiveTeamSelection) { e.TeamMember.Version = 0 }},
		{"different-team", func(e *ActiveTeamSelection) { e.TeamMember.TeamID = "other" }},
		{"different-user", func(e *ActiveTeamSelection) { e.TeamMember.UserID = identity.UserID("other") }},
		{"different-organization", func(e *ActiveTeamSelection) { e.TeamMember.OrganizationID = "other" }},
		{"different-tenant", func(e *ActiveTeamSelection) { e.TeamMember.TenantID = "other" }},
		{"old-member-incarnation", func(e *ActiveTeamSelection) { e.TeamMember.OrganizationMemberVersion = 4 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expected := activeTeamSelectionAuthoritySnapshot()
			tc.edit(&expected)
			if validActiveTeamSelectionAuthority(expected) {
				t.Fatal("incomplete or incompatible membership snapshot accepted")
			}
		})
	}
}
