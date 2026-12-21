package organization_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func TestOrganizationFieldsRejectsUnsupportedScalarKinds(t *testing.T) {
	for _, kind := range []identity.AttributeKind{identity.AttributeTime, identity.AttributeStringList, "future-kind"} {
		input := organization.OrganizationFieldsInput{Profile: organization.OrganizationFieldsProfile{SchemaID: "selected", SchemaVersion: 1, Fingerprint: [32]byte{1}}, Values: []identity.AttributeUpdate{{Name: "unsupported", Value: identity.AttributeValue{Kind: kind, Scalar: identity.AttributeScalar{Kind: kind}}}}}
		if fields, err := input.FeatureFields(); !errors.Is(err, organization.ErrInvalidInput) || fields != nil {
			t.Fatalf("unsupported kind %q escaped closed scalar profile: %v", kind, err)
		}
	}
}
