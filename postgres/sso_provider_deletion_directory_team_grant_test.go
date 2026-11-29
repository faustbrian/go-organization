package postgres

import (
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func directoryTeamRetirementScope() SSOProviderDeletionDirectoryTeamGrantRetirementScope {
	return SSOProviderDeletionDirectoryTeamGrantRetirementScope{
		Scope:     DirectoryTeamGrantScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider", ConnectionID: "connection", GroupID: "group", TeamID: "team", UserID: "member"},
		CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeGeneration: 1, SourceGeneration: 2, MappingVersion: 3, ExpectedVersion: 4,
	}
}

func TestSSOProviderDeletionDirectoryTeamGrantCommandBindsExactSource(t *testing.T) {
	scope := directoryTeamRetirementScope()
	fields, err := scope.Fields()
	if err != nil {
		t.Fatal(err)
	}
	op := SSOProviderDeletionDirectoryTeamGrantRetirementOperation()
	recordID, err := scope.Scope.RecordID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: scope.Scope.TenantID, UserID: "operator", ActorID: "operator", ActorKind: "user",
			OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 1,
			RecordID: recordID, CorrelationID: "retire-directory-team-grant"},
		Operation: op, Fields: fields,
	})
	if err != nil || !matchesSSOProviderDirectoryTeamGrantRetirementCommand(command, scope) {
		t.Fatal("matching human command did not bind exact grant", err)
	}
	for _, change := range []func(*SSOProviderDeletionDirectoryTeamGrantRetirementScope){
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.TenantID = "other" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.OrganizationID = "other" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.ProviderID = "other" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.ConnectionID = "other" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.GroupID = "other" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.TeamID = "other" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.UserID = "other" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.CascadeID = "AwMDAwMDAwMDAwMDAwMDAw" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.CascadeGeneration++ },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.SourceGeneration++ },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.MappingVersion++ },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.ExpectedVersion++ },
	} {
		changed := scope
		change(&changed)
		if matchesSSOProviderDirectoryTeamGrantRetirementCommand(command, changed) {
			t.Fatal("command accepted another source or version")
		}
	}
	for _, change := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "other" },
		func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = "service_account" },
		func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "other" },
		func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = string(scope.CascadeID) },
		func(s *identity.FeatureCommandSpec) { s.Fields = s.Fields[:len(s.Fields)-1] },
	} {
		spec, _ := command.Feature()
		change(&spec)
		other, err := identity.NewFeatureCommand(spec)
		if err == nil && matchesSSOProviderDirectoryTeamGrantRetirementCommand(other, scope) {
			t.Fatal("retirement accepted mismatched operator, record or fields")
		}
	}
}

func TestSSOProviderDeletionDirectoryTeamGrantRejectsInvalidScope(t *testing.T) {
	for _, change := range []func(*SSOProviderDeletionDirectoryTeamGrantRetirementScope){
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.ConnectionID = "" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.Scope.GroupID = "bad scope" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAAAA" },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.CascadeGeneration = 0 },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.SourceGeneration = 0 },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.MappingVersion = 0 },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.ExpectedVersion = 0 },
		func(s *SSOProviderDeletionDirectoryTeamGrantRetirementScope) { s.ExpectedVersion = math.MaxUint64 },
	} {
		scope := directoryTeamRetirementScope()
		change(&scope)
		if _, err := scope.Fields(); !errors.Is(err, organization.ErrInvalidInput) || scope.Transition() != (kernel.LifecyclePlan{}) {
			t.Fatal("invalid source scope did not fail closed", err)
		}
	}
	var repository *Repository
	if _, err := repository.RetireSSOProviderDirectoryTeamGrant(t.Context(), kernel.Work{}, nil, identity.Command{}, directoryTeamRetirementScope(), organization.CredentialAuthorityObservation{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil repository accepted", err)
	}
}
