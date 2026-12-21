package organization_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

type organizationFieldsOwner struct {
	*policyOwner
	profile organization.OrganizationFieldsProfile
	fields  []identity.AttributeUpdate
}

func (o *organizationFieldsOwner) ReadOrganizationFields(_ context.Context, q organization.OrganizationFieldsQuery) (organization.OrganizationFieldsSnapshot, error) {
	if q.Operation != organization.Get && q.Operation != organization.Update {
		return organization.OrganizationFieldsSnapshot{}, organization.ErrInvalidInput
	}
	return organization.OrganizationFieldsSnapshot{Organization: o.view.Organization, Actor: o.view.Actor, Profile: o.profile, Values: append([]identity.AttributeUpdate(nil), o.fields...)}, nil
}

func fieldsFixture(t *testing.T, modify ...func(*organization.OrganizationFieldsConfig)) (*organization.OrganizationFieldsService, organization.Authentication, *organizationFieldsOwner, *recordingPolicy) {
	t.Helper()
	var owner *organizationFieldsOwner
	base, auth, _, _, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(_ *policyReader, o *policyOwner) organization.Repository {
		owner = &organizationFieldsOwner{policyOwner: o}
		return owner
	})
	config := organization.OrganizationFieldsConfig{
		Schema: identity.AttributeSchema{ID: "organization-profile", Version: 1, Fields: []identity.FieldPolicy{{Name: "label", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}, {Name: "enabled", Kind: identity.AttributeBool, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}}},
		Normalize: func(_ context.Context, _ identity.NormalizationPolicy, v identity.AttributeScalar) (identity.AttributeScalar, error) {
			return v, nil
		},
		Validate: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
		Redact: func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{VisibleFields: in.Fields, PolicyID: "organization", PolicyVersion: 1, Reason: "visible"}, nil
		}, RedactionReasons: []identity.PolicyReason{"visible"},
	}
	for _, change := range modify {
		change(&config)
	}
	service, err := organization.NewOrganizationFieldsService(base, config)
	if err != nil {
		t.Fatal(err)
	}
	owner.profile = service.Profile()
	return service, auth, owner, policy
}

func orgString(v string) identity.AttributeValue {
	return identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: v}}
}

func TestOrganizationFieldsCreateBindsSchemaAndOwnedScalarIntent(t *testing.T) {
	s, auth, _, _ := fieldsFixture(t)
	id, _ := identity.NewCommandID()
	request := organization.OrganizationFieldsCreateRequest{CreateRequest: organization.CreateRequest{Authentication: auth, CommandID: id, ID: "new-org", Name: "New", Slug: "new", CorrelationID: "fields-create"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: orgString("Engineering")}, {Name: "enabled", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool}}}}}
	c, err := s.PrepareCreate(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	x, err := c.Input()
	if err != nil || x.Operation != organization.Create || x.OrganizationFields.Profile != s.Profile() || len(x.OrganizationFields.Values) != 2 {
		t.Fatal("typed create lost existing operation or schema", err)
	}
	if x.Descriptor().SchemaID != "organization-fields" || x.Binding.ValidateFor(x.Descriptor()) != nil || x.Binding.ValidateFor(organization.Create.Descriptor()) == nil {
		t.Fatal("selected command did not reject legacy fixed-field adapter framing")
	}
	request.Fields[0].Value = orgString("changed caller")
	x.OrganizationFields.Values[0].Value = orgString("changed accessor")
	x, _ = c.Input()
	if x.OrganizationFields.Values[0].Value.Scalar.String != "Engineering" {
		t.Fatal("typed command retained mutable fields")
	}
	fields, err := x.OrganizationFields.FeatureFields()
	if err != nil || len(fields) != 8 {
		t.Fatal("typed scalar command mapping missing complete schema/intent", err)
	}
}

func TestOrganizationFieldsRawCreateRemainsLegacyAndSelectedUnknownValuesDeny(t *testing.T) {
	base, auth, _, _, _ := policyFixture(t)
	id, _ := identity.NewCommandID()
	c, err := base.PrepareCreate(t.Context(), organization.CreateRequest{Authentication: auth, CommandID: id, ID: "new-org", Name: "New", Slug: "new", CorrelationID: "raw-create"})
	if err != nil {
		t.Fatal(err)
	}
	x, _ := c.Input()
	fields, err := x.OrganizationFields.FeatureFields()
	if err != nil || len(fields) != 0 || x.Binding.SchemaID != "organization-membership" || x.Descriptor() != organization.Create.Descriptor() {
		t.Fatal("unselected profile changed original command framing")
	}
	s, auth, _, _ := fieldsFixture(t)
	r := organization.OrganizationFieldsCreateRequest{CreateRequest: organization.CreateRequest{Authentication: auth, CommandID: id, ID: "new-org", Name: "New", Slug: "new", CorrelationID: "selected-create"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "unknown", Value: orgString("ordinary")}}}
	if c, err := s.PrepareCreate(t.Context(), r); !errors.Is(err, organization.ErrInvalidInput) || c != (organization.Command{}) {
		t.Fatal("unknown declared field was not rejected", err)
	}
	r.Fields = []identity.AttributeUpdate{{Name: "label", Value: orgString(strings.Repeat("a", 4097))}}
	if c, err := s.PrepareCreate(t.Context(), r); !errors.Is(err, organization.ErrInvalidInput) || c != (organization.Command{}) {
		t.Fatal("native scalar boundary exceeded", err)
	}
}

func TestOrganizationFieldsUpdateSupportsActualFieldOnlyChangeButRejectsNoop(t *testing.T) {
	s, auth, owner, _ := fieldsFixture(t)
	owner.fields = []identity.AttributeUpdate{{Name: "label", Value: orgString("before")}}
	r := organization.OrganizationFieldsUpdateRequest{UpdateRequest: updateRequest(t, auth), SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: orgString("after")}}}
	r.Name, r.Slug = owner.view.Organization.Name, owner.view.Organization.Slug
	c, err := s.PrepareUpdate(t.Context(), r)
	if err != nil {
		t.Fatal("actual field-only change rejected", err)
	}
	x, _ := c.Input()
	if x.Organization != owner.view.Organization || x.Operation != organization.Update || x.OrganizationFields.Values[0].Value.Scalar.String != "after" {
		t.Fatal("field-only change fabricated metadata or lost exact version")
	}
	r.Fields[0].Value = orgString("before")
	if c, err := s.PrepareUpdate(t.Context(), r); !errors.Is(err, organization.ErrConflict) || c != (organization.Command{}) {
		t.Fatal("true no-op admitted", err)
	}
}

func TestOrganizationFieldsGetReturnsSeparateProjectionAndCurrentAuthority(t *testing.T) {
	s, auth, owner, policy := fieldsFixture(t)
	owner.fields = []identity.AttributeUpdate{{Name: "label", Value: orgString("Engineering")}}
	r := organization.ReadRequest{Authentication: auth, OrganizationID: "org", CorrelationID: "fields-get"}
	out, err := s.Get(t.Context(), r)
	if err != nil || out.Organization != owner.view.Organization || out.Profile != s.Profile() || len(out.Fields) != 1 {
		t.Fatal("separate current field projection failed", err)
	}
	out.Fields[0].Value = orgString("mutated output")
	if owner.fields[0].Value.Scalar.String != "Engineering" {
		t.Fatal("projection aliases owner")
	}
	policy.beforeReturn = func() { owner.view.Organization.Version++ }
	if out, err := s.Get(t.Context(), r); err == nil || len(out.Fields) != 0 || out.Organization != (organization.Organization{}) {
		t.Fatal("changed current authority disclosed field projection")
	}
}

func TestOrganizationFieldsRejectsWrongSchemaAndOrdinaryMemberMutation(t *testing.T) {
	s, auth, owner, _ := fieldsFixture(t)
	r := organization.OrganizationFieldsUpdateRequest{UpdateRequest: updateRequest(t, auth), SchemaVersion: 2, Fields: []identity.AttributeUpdate{{Name: "label", Value: orgString("new")}}}
	if c, err := s.PrepareUpdate(t.Context(), r); err == nil || c != (organization.Command{}) {
		t.Fatal("wrong schema admitted")
	}
	r.SchemaVersion = 1
	owner.view.Actor.Role = organization.RoleMember
	if c, err := s.PrepareUpdate(t.Context(), r); !errors.Is(err, organization.ErrForbidden) || c != (organization.Command{}) {
		t.Fatal("field profile broadened member writes", err)
	}
}

func TestOrganizationFieldsNamedScalarBudgetIncludesHeaderAndMergedValues(t *testing.T) {
	s, auth, owner, _ := fieldsFixture(t, func(c *organization.OrganizationFieldsConfig) { c.Schema.Fields[1].Kind = identity.AttributeString })
	owner.fields = []identity.AttributeUpdate{{Name: "label", Value: orgString(strings.Repeat("a", 3800))}, {Name: "enabled", Value: orgString(strings.Repeat("b", 3800))}}
	if _, err := (organization.OrganizationFieldsInput{Profile: s.Profile(), Values: owner.fields}).FeatureFields(); err != nil {
		t.Fatal("bounded current projection rejected", err)
	}
	r := organization.OrganizationFieldsUpdateRequest{UpdateRequest: updateRequest(t, auth), SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "enabled", Value: orgString(strings.Repeat("c", 4096))}}}
	r.Name, r.Slug = owner.view.Organization.Name, owner.view.Organization.Slug
	if c, err := s.PrepareUpdate(t.Context(), r); !errors.Is(err, organization.ErrInvalidInput) || c != (organization.Command{}) {
		t.Fatal("small update exceeded merged stored projection budget", err)
	}
	oversized := organization.OrganizationFieldsInput{Profile: s.Profile(), Values: []identity.AttributeUpdate{{Name: "label", Value: orgString(strings.Repeat("a", 4000))}, {Name: "enabled", Value: orgString(strings.Repeat("b", 4000))}}}
	if fields, err := oversized.FeatureFields(); !errors.Is(err, organization.ErrInvalidInput) || fields != nil {
		t.Fatal("field payload omitted schema/header accounting", err)
	}
}
