package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func TestOrganizationFieldsNativeUnsupportedKindsRemainRejected(t *testing.T) {
	for _, kind := range []identity.AttributeKind{identity.AttributeTime, identity.AttributeStringList, "future-kind"} {
		value := identity.AttributeUpdate{Name: "label", Value: identity.AttributeValue{Kind: kind, Scalar: identity.AttributeScalar{Kind: kind}}}
		arguments, err := organizationFieldsValueArguments("tenant", "organization", 1, value)
		var conflict identity.ConflictError
		if !errors.As(err, &conflict) || arguments != nil {
			t.Fatalf("unsupported kind %q acquired write arguments: %v", kind, err)
		}
		config := nativeFieldsConfig()
		profile, err := config.Profile()
		if err != nil {
			t.Fatal(err)
		}
		fields, err := (organization.OrganizationFieldsInput{Profile: profile, Values: []identity.AttributeUpdate{{Name: "label", Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "ordinary"}}}}}).FeatureFields()
		if err != nil {
			t.Fatal(err)
		}
		values := make(map[string]identity.FeatureValue, len(fields))
		for _, field := range fields {
			values[field.Name] = field.Value
		}
		config.Schema.Fields[0].Kind = kind
		participant := &Contributor{config: ContributorConfig{OrganizationFields: &config}, organizationFields: profile}
		if decoded, err := participant.decodeOrganizationFields(values); !errors.Is(err, organization.ErrInvalidInput) || decoded.Profile != (organization.OrganizationFieldsProfile{}) || decoded.Values != nil {
			t.Fatalf("unsupported kind %q acquired native intent: %v", kind, err)
		}
	}
}
