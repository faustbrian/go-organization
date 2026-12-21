package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func TestSCIMGroupMembershipObservationRequiresOriginalRepositoryAndWork(t *testing.T) {
	source := DirectoryTeamGrantScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", GroupID: "group", TeamID: "team", UserID: "member"}
	for _, repository := range []*Repository{nil, {}} {
		for _, ctx := range []context.Context{nil, t.Context()} {
			got, err := repository.ObserveSCIMManagedReconcileDirectoryTeamMembership(ctx, kernel.Work{}, nil, identity.Command{}, source)
			if !errors.Is(err, organization.ErrInvalidInput) || got != (DirectoryTeamMembershipObservation{}) {
				t.Fatal("unowned Work exposed selected Group attribution", got, err)
			}
		}
	}
}

func TestSCIMGroupMembershipObservationRequiresOriginalExactPartition(t *testing.T) {
	b, registration, spec, original := scimMembershipObservationScope()
	source := DirectoryTeamGrantScope{TenantID: original.TenantID, OrganizationID: original.OrganizationID, ProviderID: original.ProviderID, ConnectionID: original.ConnectionID, GroupID: "group", TeamID: "team", UserID: "member"}
	if err := requireSCIMGroupMembershipObservationScope(b, registration, kernel.LifecyclePlan{}, spec, source); err != nil {
		t.Fatal("exact original Group contribution denied", err)
	}
	for _, edit := range []func(*DirectoryTeamGrantScope){
		func(s *DirectoryTeamGrantScope) { s.TenantID = "other" },
		func(s *DirectoryTeamGrantScope) { s.OrganizationID = "other" },
		func(s *DirectoryTeamGrantScope) { s.ProviderID = "other" },
		func(s *DirectoryTeamGrantScope) { s.ConnectionID = "other" },
		func(s *DirectoryTeamGrantScope) { s.GroupID = "" },
		func(s *DirectoryTeamGrantScope) { s.TeamID = "" },
		func(s *DirectoryTeamGrantScope) { s.UserID = "" },
	} {
		changed := source
		edit(&changed)
		if err := requireSCIMGroupMembershipObservationScope(b, registration, kernel.LifecyclePlan{}, spec, changed); err == nil {
			t.Fatal("foreign or partial Group source admitted")
		}
	}
}
