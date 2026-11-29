package postgres

import (
	"reflect"
	"testing"
)

func TestSSOProviderDirectoryExhaustionBindsExactGenerationAndSource(t *testing.T) {
	s := SSOProviderDirectoryInventoryScope{TenantID: "tenant", OrganizationID: "organization", ProviderID: "provider",
		CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", SourceGeneration: 2, MappingVersion: 3}
	first, err := s.ExhaustionFields(1)
	if err != nil || len(first) == 0 || SSOProviderDirectoryExhaustionTransition().AfterVersion != 1 {
		t.Fatal("exact exhaustion scope cannot bind native Work", err)
	}
	next, err := s.ExhaustionFields(2)
	if err != nil || reflect.DeepEqual(first, next) {
		t.Fatal("another cascade generation reused the original commitment", err)
	}
	s.MappingVersion++
	other, err := s.ExhaustionFields(1)
	if err != nil || reflect.DeepEqual(first, other) {
		t.Fatal("another source mapping reused the original commitment", err)
	}
	if fields, err := s.ExhaustionFields(0); err == nil || len(fields) != 0 {
		t.Fatal("unbound generation produced an exhaustion commitment")
	}
}
