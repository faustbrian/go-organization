package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestDirectoryTeamMemberBindingRejectsMissingWrongAndUnexpectedEvidence(t *testing.T) {
	input := DirectoryTeamGrantInput{
		Scope:   DirectoryTeamGrantScope{TenantID: "tenant", OrganizationID: "org", ProviderID: "provider", ConnectionID: "connection", GroupID: "group", TeamID: "team", UserID: "member"},
		ActorID: "service", User: identity.User{TenantID: "tenant", ID: "member", Status: identity.StatusActive, Version: 1},
		OrganizationVersion: 1, CredentialVersion: 1, MemberVersion: 1, MemberAuthorizationVersion: 1, TeamVersion: 1, Active: true,
	}
	source := DirectoryTeamMemberSource{Scope: input.Scope, MemberResourceID: "resource", ProviderVersion: 1, MappingVersion: 2, ConnectionVersion: 3}
	update, err := NewDirectoryTeamGrantUpdateWithMemberSource(input, source)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := NewDirectoryTeamGrantUpdate(input)
	for _, tc := range []struct {
		name    string
		update  DirectoryTeamGrantUpdate
		mode    string
		allowed bool
	}{
		{"exact", update, "exact", true}, {"missing", update, "omit", false},
		{"wrong", update, "wrong", false}, {"legacy", legacy, "omit", true},
		{"unexpected on legacy", legacy, "exact", false}, {"zero update", DirectoryTeamGrantUpdate{}, "exact", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fields := []identity.FeatureField{}
			if tc.mode != "omit" {
				evidence, _ := update.MemberSourceField()
				if tc.mode == "wrong" {
					evidence.Value.Bytes[0] ^= 0xff
				}
				fields = append(fields, evidence)
			}
			// A separate ordinary field keeps the legacy command nonempty.
			grant, _ := legacy.Field()
			fields = append(fields, grant)
			operation := directoryTeamGrantOperation()
			binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: input.Scope.TenantID, UserID: input.Scope.UserID,
				ActorKind: authorization.SubjectServiceAccount, ActorID: input.ActorID, OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
				PolicyID: "directory", PolicyVersion: 1, CorrelationID: "test", RecordID: legacy.RecordID()}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: operation, Binding: binding, Fields: fields})
			if err != nil {
				t.Fatal("prepare original bounded feature", err)
			}
			if err := requireDirectoryTeamMemberBinding(command, tc.update); (err == nil) != tc.allowed {
				t.Fatal("wrong member evidence disposition", err)
			}
		})
	}
}
