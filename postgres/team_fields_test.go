package postgres

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func nativeTeamFieldsConfig() organization.TeamFieldsConfig {
	return organization.TeamFieldsConfig{Schema: identity.AttributeSchema{ID: "ordinary-organization", Version: 1, Fields: []identity.FieldPolicy{{Name: "label", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}}}}
}

func TestTeamFieldsCodecRejectsChangedScalarOrSchema(t *testing.T) {
	config := nativeTeamFieldsConfig()
	profile, err := config.Profile()
	if err != nil {
		t.Fatal(err)
	}
	p := &Contributor{config: ContributorConfig{TeamFields: &config}, teamFields: profile}
	input := organization.TeamFieldsInput{Profile: profile, Values: []identity.AttributeUpdate{{Name: "label", Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "ordinary"}}}}}
	fields, err := input.FeatureFields()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]identity.FeatureValue{}
	for _, field := range fields {
		values[field.Name] = field.Value
	}
	for name, mutate := range map[string]func(map[string]identity.FeatureValue){
		"schema": func(v map[string]identity.FeatureValue) {
			v["team.fields.schema-id"] = identity.FeatureValue{Kind: identity.FeatureText, Text: "other"}
		},
		"fingerprint": func(v map[string]identity.FeatureValue) {
			v["team.fields.fingerprint"] = identity.FeatureValue{Kind: identity.FeatureText, Text: "bad"}
		},
		"unknown": func(v map[string]identity.FeatureValue) {
			v["team.fields.f0-name"] = identity.FeatureValue{Kind: identity.FeatureText, Text: "unknown"}
		},
		"wrong-kind": func(v map[string]identity.FeatureValue) {
			v["team.fields.f0-value"] = identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}
		},
		"inactive-arm": func(v map[string]identity.FeatureValue) {
			value := v["team.fields.f0-value"]
			value.Bool = true
			v["team.fields.f0-value"] = value
		},
		"extra": func(v map[string]identity.FeatureValue) {
			v["team.fields.extra"] = identity.FeatureValue{Kind: identity.FeatureText, Text: "extra"}
		},
		"count": func(v map[string]identity.FeatureValue) {
			v["team.fields.count"] = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 17}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := maps.Clone(values)
			mutate(changed)
			if got, err := p.decodeTeamFields(changed); !errors.Is(err, organization.ErrInvalidInput) || got.Profile != (organization.TeamFieldsProfile{}) || len(got.Values) != 0 {
				t.Fatal("changed selected command acquired native intent", err)
			}
		})
	}
	for _, old := range []*Contributor{nil, {}, {config: ContributorConfig{TeamFields: &config}}} {
		if _, err := old.decodeTeamFields(values); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unselected owner admitted fields", err)
		}
	}
}

func TestTeamFieldsCodecBindsExactSelectedSchemaAndValues(t *testing.T) {
	config := nativeTeamFieldsConfig()
	profile, err := config.Profile()
	if err != nil {
		t.Fatal(err)
	}
	p := &Contributor{config: ContributorConfig{TeamFields: &config}, teamFields: profile}
	input := organization.TeamFieldsInput{Profile: profile, Values: []identity.AttributeUpdate{{Name: "label", Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "Engineering"}}}}}
	fields, err := input.FeatureFields()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]identity.FeatureValue{}
	for _, field := range fields {
		values[field.Name] = field.Value
	}
	got, err := p.decodeTeamFields(values)
	if err != nil || !reflect.DeepEqual(got, input) {
		t.Fatal("selected native scalar intent changed", err)
	}
	values["team.fields.schema-version"] = identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 2}
	if _, err := p.decodeTeamFields(values); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("wrong schema version admitted", err)
	}
}

func TestTeamFieldsNativeSelectionRequiresConfiguredOwner(t *testing.T) {
	for _, s := range []*Service{nil, {}} {
		if _, err := s.PrepareCreateTeamFields(context.Background(), organization.TeamFieldsCreateRequest{}, "127.0.0.1"); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unconfigured typed create admitted", err)
		}
		if _, err := s.PrepareUpdateTeamFields(context.Background(), organization.TeamFieldsUpdateRequest{}, "127.0.0.1"); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unconfigured typed update admitted", err)
		}
		if _, err := s.GetTeamFields(context.Background(), organization.TeamReadRequest{}); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unconfigured typed read admitted", err)
		}
	}
}
