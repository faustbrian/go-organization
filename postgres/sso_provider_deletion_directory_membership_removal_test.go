package postgres

import "testing"

func TestSSOProviderDeletionDirectoryMembershipRemovalBindsOriginalSource(t *testing.T) {
	grant := providerDeletionMembershipScope()
	scope := SSOProviderDeletionDirectoryMembershipRemovalScope{
		Source: grant.Source, MemberVersion: grant.MemberVersion, ExpectedVersion: grant.ExpectedVersion,
		ConnectionVersion: 4, ResourceVersion: 7, CascadeID: grant.CascadeID,
		CascadeGeneration: grant.CascadeGeneration, SourceGeneration: grant.SourceGeneration, MappingVersion: grant.MappingVersion,
	}
	fields, err := scope.Fields()
	if err != nil || scope.RecordID() == "" || scope.Transition().AfterVersion != scope.ExpectedVersion+1 {
		t.Fatal("valid removal scope is not usable", err)
	}
	if len(fields) == 0 {
		t.Fatal("removal scope emitted no original Work fields")
	}

	successor := scope
	successor.ExpectedVersion++
	successor.ResourceVersion++
	if successor.RecordID() != scope.RecordID() || successor.Transition().BeforeVersion != scope.ExpectedVersion+1 {
		t.Fatal("source versions did not remain in the original incarnation stream")
	}
	replacement := scope
	replacement.MemberVersion++
	if replacement.RecordID() == scope.RecordID() {
		t.Fatal("different membership incarnations shared a lifecycle stream")
	}
	invalid := scope
	invalid.ResourceVersion = 0
	if _, err := invalid.Fields(); err == nil || invalid.RecordID() != "" || invalid.Transition().AfterVersion != 0 {
		t.Fatal("unversioned retained resource could produce a removal command")
	}
}
