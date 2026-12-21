package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func nativeFieldsConfig() organization.OrganizationFieldsConfig {
	return organization.OrganizationFieldsConfig{Schema: identity.AttributeSchema{ID: "ordinary-organization", Version: 1, Fields: []identity.FieldPolicy{{Name: "label", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}}}}
}

func TestOrganizationFieldsCodecBindsExactSelectedSchemaAndValues(t *testing.T) {
	config := nativeFieldsConfig()
	profile, err := config.Profile()
	if err != nil {
		t.Fatal(err)
	}
	p := &Contributor{config: ContributorConfig{OrganizationFields: &config}, organizationFields: profile}
	input := organization.OrganizationFieldsInput{Profile: profile, Values: []identity.AttributeUpdate{{Name: "label", Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "Engineering"}}}}}
	fields, err := input.FeatureFields()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]identity.FeatureValue{}
	for _, field := range fields {
		values[field.Name] = field.Value
	}
	got, err := p.decodeOrganizationFields(values)
	if err != nil || !reflect.DeepEqual(got, input) {
		t.Fatal("selected native scalar intent changed", err)
	}
	values["organization.fields.schema-version"] = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 2}
	if _, err := p.decodeOrganizationFields(values); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("wrong schema version admitted", err)
	}
}

func TestOrganizationFieldsNativeSelectionRequiresConfiguredOwner(t *testing.T) {
	for _, s := range []*Service{nil, {}} {
		if _, err := s.PrepareCreateFields(context.Background(), organization.OrganizationFieldsCreateRequest{}, "127.0.0.1"); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unconfigured typed create admitted", err)
		}
		if _, err := s.PrepareUpdateFields(context.Background(), organization.OrganizationFieldsUpdateRequest{}, "127.0.0.1"); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unconfigured typed update admitted", err)
		}
		if _, err := s.GetOrganizationFields(context.Background(), organization.ReadRequest{}); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unconfigured typed read admitted", err)
		}
	}
}
