package postgres

import (
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func providerDeletionMembershipScope() SSOProviderDeletionDirectoryMembershipGrantRetirementScope {
	return SSOProviderDeletionDirectoryMembershipGrantRetirementScope{
		Source:        DirectoryMembershipSource{TenantID: "tenant", OrganizationID: "organization", UserID: "member", ProviderID: "provider", ConnectionID: "connection", ResourceID: "resource"},
		MemberVersion: 1, ExpectedVersion: 7, CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", CascadeGeneration: 1, SourceGeneration: 2, MappingVersion: 3,
	}
}

func TestSSOProviderDeletionDirectoryMembershipGrantBindsExactContribution(t *testing.T) {
	scope := providerDeletionMembershipScope()
	fields, err := scope.Fields()
	if err != nil {
		t.Fatal(err)
	}
	recordID, err := scope.RecordID()
	if err != nil {
		t.Fatal(err)
	}
	op := SSOProviderDeletionDirectoryMembershipGrantRetirementOperation()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: op, Fields: fields,
		Binding: identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: scope.Source.TenantID, UserID: "operator", ActorID: "operator", ActorKind: "user", RecordID: recordID,
			OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "sso", PolicyVersion: 1, CorrelationID: "retire-membership"}})
	if err != nil || !matchesSSOProviderDirectoryMembershipGrantRetirementCommand(command, scope) {
		t.Fatal("exact human command rejected", err)
	}
	for _, change := range []func(*SSOProviderDeletionDirectoryMembershipGrantRetirementScope){
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.Source.TenantID = "other" },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.Source.OrganizationID = "other" },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.Source.UserID = "other" },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.Source.ProviderID = "other" },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.Source.ConnectionID = "other" },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.Source.ResourceID = "Resource" },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.MemberVersion++ },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.ExpectedVersion++ },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.CascadeID = "AwMDAwMDAwMDAwMDAwMDAw"
		},
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.CascadeGeneration++ },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.SourceGeneration++ },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.MappingVersion++ },
	} {
		changed := scope
		change(&changed)
		if matchesSSOProviderDirectoryMembershipGrantRetirementCommand(command, changed) {
			t.Fatal("command accepted another contribution or cascade")
		}
	}
	for _, change := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = string(scope.CascadeID) },
		func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "other" },
		func(s *identity.FeatureCommandSpec) { s.Fields = s.Fields[:len(s.Fields)-1] },
	} {
		spec, _ := command.Feature()
		change(&spec)
		other, err := identity.NewFeatureCommand(spec)
		if err == nil && matchesSSOProviderDirectoryMembershipGrantRetirementCommand(other, scope) {
			t.Fatal("foreign record, actor or incomplete fields accepted")
		}
	}
}

func TestSSOProviderDeletionDirectoryMembershipGrantIncarnationsHaveDistinctRecords(t *testing.T) {
	first := providerDeletionMembershipScope()
	second := first
	second.MemberVersion++
	a, err := first.RecordID()
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.RecordID()
	if err != nil || a == b {
		t.Fatal("retained incarnations share lifecycle stream", err)
	}
	second = first
	second.ExpectedVersion++
	b, err = second.RecordID()
	if err != nil || a != b {
		t.Fatal("contribution successor changed lifecycle identity", err)
	}
}

func TestSSOProviderDeletionDirectoryMembershipGrantInvalidScope(t *testing.T) {
	for _, change := range []func(*SSOProviderDeletionDirectoryMembershipGrantRetirementScope){
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.Source.ResourceID = "" },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.MemberVersion = 0 },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.ExpectedVersion = 0 },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.ExpectedVersion = math.MaxUint64
		},
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) {
			s.CascadeID = "AAAAAAAAAAAAAAAAAAAAAA"
		},
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.CascadeGeneration = 0 },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.SourceGeneration = 0 },
		func(s *SSOProviderDeletionDirectoryMembershipGrantRetirementScope) { s.MappingVersion = 0 },
	} {
		scope := providerDeletionMembershipScope()
		change(&scope)
		if _, err := scope.Fields(); err == nil || scope.Transition() != (kernel.LifecyclePlan{}) {
			t.Fatal("invalid retirement scope accepted")
		}
	}
}

func TestSSOProviderDeletionDirectoryMembershipGrantRequiresDistinctExactSurvivor(t *testing.T) {
	scope := providerDeletionMembershipScope()
	peer := scope.Source
	peer.ProviderID, peer.ConnectionID, peer.ResourceID = "independent", "peer-connection", "peer-resource"
	scope.Survivor = SSOProviderDeletionDirectoryMembershipGrantSurvivor{Source: peer, ExpectedVersion: 9, SourceGeneration: 2, MappingVersion: 3}
	if _, err := scope.Fields(); err != nil {
		t.Fatal("exact independent peer rejected", err)
	}
	for _, change := range []func(*SSOProviderDeletionDirectoryMembershipGrantSurvivor){
		func(p *SSOProviderDeletionDirectoryMembershipGrantSurvivor) {
			p.Source.ProviderID = scope.Source.ProviderID
		},
		func(p *SSOProviderDeletionDirectoryMembershipGrantSurvivor) { p.Source.TenantID = "foreign" },
		func(p *SSOProviderDeletionDirectoryMembershipGrantSurvivor) { p.Source.OrganizationID = "foreign" },
		func(p *SSOProviderDeletionDirectoryMembershipGrantSurvivor) { p.Source.UserID = "foreign" },
		func(p *SSOProviderDeletionDirectoryMembershipGrantSurvivor) { p.ExpectedVersion = 0 },
		func(p *SSOProviderDeletionDirectoryMembershipGrantSurvivor) { p.SourceGeneration = 0 },
		func(p *SSOProviderDeletionDirectoryMembershipGrantSurvivor) { p.MappingVersion = 0 },
	} {
		changed := scope
		change(&changed.Survivor)
		if _, err := changed.Fields(); err == nil {
			t.Fatal("same-provider or unbound peer accepted")
		}
	}
}
