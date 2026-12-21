package organization_test

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func ExampleTeamFieldsInput_FeatureFields() {
	declared := organization.TeamFieldsConfig{Schema: identity.AttributeSchema{ID: "team-profile", Version: 1, Fields: []identity.FieldPolicy{
		{Name: "enabled", Kind: identity.AttributeBool, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1},
	}}}
	// This is trusted structural configuration, not a request-supplied profile
	// or permission grant. The existing native owner must admit the whole command.
	profile, err := declared.Profile()
	if err != nil {
		panic(err)
	}
	fields, err := (organization.TeamFieldsInput{Profile: profile, Values: []identity.AttributeUpdate{{Name: "enabled", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool}}}}}).FeatureFields()
	if err != nil {
		panic(err)
	}
	last := fields[len(fields)-1]
	fmt.Printf("%s bool=%t value=%t\n", last.Name, last.Value.Kind == identity.FeatureBool, last.Value.Bool)
	// Output: team.fields.f0-value bool=true value=false
}
