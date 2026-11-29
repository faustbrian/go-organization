package postgres

import (
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func roleRetirementScope() SSOProviderDeletionRoleRetirementScope {
	return SSOProviderDeletionRoleRetirementScope{
		TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider",
		CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeGeneration: 1, SourceGeneration: 2, MappingVersion: 1,
	}
}

func TestSSOProviderDeletionRoleRetirementFieldsBindExactCheckpoint(t *testing.T) {
	scope := roleRetirementScope()
	fields, err := scope.Fields()
	if err != nil || len(fields) != 8 {
		t.Fatal("valid exact checkpoint unavailable", fields, err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: scope.TenantID, UserID: "operator", ActorID: "operator", ActorKind: "user",
			OperationID: SSOProviderDeletionRoleRetirementOperation().OperationID, SchemaID: SSOProviderDeletionRoleRetirementOperation().SchemaID, SchemaVersion: 1,
			PolicyID: "policy", PolicyVersion: 1, RecordID: string(scope.CascadeID), CorrelationID: "retire-provider-roles"},
		Operation: SSOProviderDeletionRoleRetirementOperation(), Fields: fields,
	})
	if err != nil || !matchesSSOProviderRoleRetirementCommand(command, scope) {
		t.Fatal("matching command did not bind checkpoint", err)
	}
	for _, change := range []func(*SSOProviderDeletionRoleRetirementScope){
		func(s *SSOProviderDeletionRoleRetirementScope) { s.TenantID = "other" },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.OrganizationID = "other" },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.ProviderID = "other" },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.CascadeID = "AwMDAwMDAwMDAwMDAwMDAw" },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.CascadeGeneration++ },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.SourceGeneration++ },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.MappingVersion++ },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.ExpectedRevision++ },
	} {
		changed := scope
		change(&changed)
		if matchesSSOProviderRoleRetirementCommand(command, changed) {
			t.Fatal("command accepted another retirement scope or checkpoint")
		}
	}
}

func TestSSOProviderDeletionRoleRetirementRejectsInvalidScope(t *testing.T) {
	for _, change := range []func(*SSOProviderDeletionRoleRetirementScope){
		func(s *SSOProviderDeletionRoleRetirementScope) { s.TenantID = "" },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.OrganizationID = "bad scope" },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.ProviderID = "" },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAAAA" },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.CascadeGeneration = 0 },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.SourceGeneration = 0 },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.MappingVersion = 0 },
		func(s *SSOProviderDeletionRoleRetirementScope) { s.ExpectedRevision = math.MaxUint64 },
	} {
		scope := roleRetirementScope()
		change(&scope)
		if _, err := scope.Fields(); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("invalid scope did not fail closed", err)
		}
	}
	var repository *Repository
	_, err := repository.RetireSSOProviderRoleLinks(t.Context(), kernel.Work{}, nil, identity.Command{}, roleRetirementScope(), organization.CredentialAuthorityObservation{})
	if !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("zero repository accepted", err)
	}
}
