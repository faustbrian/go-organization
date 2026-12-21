package organization_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

type teamFieldsOwner struct {
	*policyOwner
	profile    organization.TeamFieldsProfile
	fields     []identity.AttributeUpdate
	beforeRead func()
}

func (o *teamFieldsOwner) ReadTeamFields(_ context.Context, q organization.TeamFieldsQuery) (organization.TeamFieldsSnapshot, error) {
	if q.Operation != organization.GetTeam && q.Operation != organization.UpdateTeam {
		return organization.TeamFieldsSnapshot{}, organization.ErrInvalidInput
	}
	if o.beforeRead != nil {
		o.beforeRead()
	}
	return organization.TeamFieldsSnapshot{Organization: o.view.Organization, Actor: o.view.Actor, Team: o.view.Team, Profile: o.profile, Values: append([]identity.AttributeUpdate(nil), o.fields...)}, nil
}

func teamFieldsFixture(t *testing.T, modify ...func(*organization.TeamFieldsConfig)) (*organization.TeamFieldsService, *organization.Service, organization.Authentication, *teamFieldsOwner, *recordingPolicy) {
	t.Helper()
	var owner *teamFieldsOwner
	base, auth, _, _, policy := policyFixtureRepository(t, organization.TeamConfig{Version: 1, MaximumTeams: 100, MaximumMembers: 100, LifecycleVersion: 1}, organization.DomainConfig{}, func(_ *policyReader, o *policyOwner) organization.Repository {
		owner = &teamFieldsOwner{policyOwner: o}
		return owner
	})
	config := organization.TeamFieldsConfig{Schema: identity.AttributeSchema{ID: "team-profile", Version: 1, Fields: []identity.FieldPolicy{
		{Name: "label", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1},
		{Name: "enabled", Kind: identity.AttributeBool, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1},
		{Name: "counter", Kind: identity.AttributeInt64, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1, Default: identity.AttributeValue{Kind: identity.AttributeInt64, Scalar: identity.AttributeScalar{Kind: identity.AttributeInt64}}},
	}}, Normalize: func(_ context.Context, _ identity.NormalizationPolicy, v identity.AttributeScalar) (identity.AttributeScalar, error) {
		return v, nil
	}, Validate: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
		Redact: func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{PolicyID: "organization", PolicyVersion: 1, Reason: "visible", VisibleFields: in.Fields}, nil
		}, RedactionReasons: []identity.PolicyReason{"visible"}}
	for _, change := range modify {
		change(&config)
	}
	service, err := organization.NewTeamFieldsService(base, config)
	if err != nil {
		t.Fatal(err)
	}
	owner.profile = service.Profile()
	return service, base, auth, owner, policy
}

func TestTeamFieldsCreateFieldOnlyUpdateAndProjection(t *testing.T) {
	s, base, auth, owner, _ := teamFieldsFixture(t)
	id, _ := identity.NewCommandID()
	create := organization.TeamFieldsCreateRequest{CreateTeamRequest: organization.CreateTeamRequest{Authentication: auth, CommandID: id, OrganizationID: "org", TeamID: "engineering", OrganizationVersion: 7, Name: "Engineering", CorrelationID: "team-fields-create"}, SchemaVersion: 1,
		Fields: []identity.AttributeUpdate{{Name: "label", Value: orgString("Platform")}, {Name: "enabled", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool}}}}}
	command, err := s.PrepareCreate(t.Context(), create)
	if err != nil {
		t.Fatal(err)
	}
	x, err := command.Input()
	if err != nil || x.Team.ID != "engineering" || x.Team.Version != 0 || x.Organization.Version != 7 || len(x.TeamFields.Values) != 3 || x.TeamFields.Values[1].Value.Scalar.Bool || x.TeamFields.Values[2].Value.Scalar.Int64 != 0 || x.Binding.ValidateFor(x.Descriptor()) != nil || x.Descriptor().SchemaID != "organization-team-fields" || x.Binding.ValidateFor(organization.CreateTeam.Descriptor()) == nil {
		t.Fatal("selected team create lost exact team/schema/default/false/zero", err)
	}
	create.Fields[0].Value = orgString("caller changed")
	x.TeamFields.Values[0].Value = orgString("accessor changed")
	x, _ = command.Input()
	if x.TeamFields.Values[0].Value.Scalar.String != "Platform" {
		t.Fatal("selected team command retained caller storage")
	}
	// This is an authoritative root-policy snapshot fixture, not native commit proof.
	owner.view.Team = x.Team
	owner.view.Team.Version = 2
	owner.fields = x.TeamFields.Values
	update := organization.TeamFieldsUpdateRequest{UpdateTeamRequest: organization.UpdateTeamRequest{Authentication: auth, CommandID: id, OrganizationID: "org", TeamID: "engineering", OrganizationVersion: 7, TeamVersion: 2, Name: "Engineering", CorrelationID: "team-fields-update"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: orgString("Changed")}}}
	if _, err := base.PrepareUpdateTeam(t.Context(), update.UpdateTeamRequest); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("raw same-name update changed", err)
	}
	command, err = s.PrepareUpdate(t.Context(), update)
	if err != nil {
		t.Fatal("actual field-only change rejected", err)
	}
	x, _ = command.Input()
	if x.Operation != organization.UpdateTeam || x.Team != owner.view.Team || x.Organization.Version != 7 || len(x.TeamFields.Values) != 1 || x.TeamFields.Values[0].Value.Scalar.String != "Changed" {
		t.Fatal("field-only update fabricated metadata or defaulted omitted values")
	}
	owner.fields[0] = x.TeamFields.Values[0]
	if _, err := s.PrepareUpdate(t.Context(), update); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("actual selected no-op admitted", err)
	}
	view, err := s.Get(t.Context(), organization.TeamReadRequest{Authentication: auth, OrganizationID: "org", TeamID: "engineering", CorrelationID: "team-fields-get"})
	if err != nil || view.Team != owner.view.Team || view.Organization != owner.view.Organization || len(view.Fields) != 3 || view.Fields[0].Value.Scalar.String != "Changed" {
		t.Fatal("current separate team projection failed", err)
	}
}

func TestTeamFieldsKeepsCurrentManagerActionAndExactEpochs(t *testing.T) {
	s, _, auth, owner, policy := teamFieldsFixture(t)
	owner.view.Team = organization.Team{ID: "engineering", OrganizationID: "org", TenantID: "tenant-a", Name: "Engineering", Version: 2}
	owner.fields = []identity.AttributeUpdate{{Name: "label", Value: orgString("Old")}}
	id, _ := identity.NewCommandID()
	r := organization.TeamFieldsUpdateRequest{UpdateTeamRequest: organization.UpdateTeamRequest{Authentication: auth, CommandID: id, OrganizationID: "org", TeamID: "engineering", OrganizationVersion: 7, TeamVersion: 2, Name: "Engineering", CorrelationID: "team-field-scope"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: orgString("New")}}}
	r.TeamVersion = 1
	if _, err := s.PrepareUpdate(t.Context(), r); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("stale team admitted", err)
	}
	r.TeamVersion = 2
	r.OrganizationVersion = 6
	if _, err := s.PrepareUpdate(t.Context(), r); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("stale organization admitted", err)
	}
	r.OrganizationVersion = 7
	owner.view.Actor.Role = organization.RoleMember
	if _, err := s.PrepareUpdate(t.Context(), r); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("ordinary member obtained team-write authority", err)
	}
	owner.view.Actor.Role = organization.RoleOwner
	policy.outcome = authorization.Deny
	if _, err := s.PrepareUpdate(t.Context(), r); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("team policy denial bypassed", err)
	}
	policy.outcome = authorization.Allow
	if _, err := s.PrepareUpdate(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	team, _ := policy.last.Request.Resource.Attributes["organization.team-id"].String()
	version, _ := policy.last.Request.Resource.Attributes["organization.team-version"].String()
	if policy.last.Request.Resource.Type != "organization" || policy.last.Request.Resource.ID != "org" || policy.last.Request.Action != authorization.Action(organization.UpdateTeam) || team != "engineering" || version != "2" {
		t.Fatal("team fields changed permission owner or lost immutable exact team binding")
	}
	policy.beforeReturn = func() {
		field, _ := policy.last.Request.Resource.Attributes["identity.field"].String()
		policy.outcome = authorization.Allow
		if field == "label" {
			policy.outcome = authorization.Deny
		}
	}
	if _, err := s.PrepareUpdate(t.Context(), r); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("per-field write denial bypassed", err)
	}
}

func TestTeamFieldsProjectionRetainsRedactionAndStableSnapshot(t *testing.T) {
	s, _, auth, owner, _ := teamFieldsFixture(t, func(c *organization.TeamFieldsConfig) {
		c.Redact = func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{PolicyID: "organization", PolicyVersion: 1, Reason: "visible", RedactedFields: in.Fields}, nil
		}
	})
	owner.view.Team = organization.Team{ID: "engineering", OrganizationID: "org", TenantID: "tenant-a", Name: "Engineering", Version: 2}
	owner.fields = []identity.AttributeUpdate{{Name: "label", Value: orgString("Private")}}
	r := organization.TeamReadRequest{Authentication: auth, OrganizationID: "org", TeamID: "engineering", CorrelationID: "team-fields-read"}
	view, err := s.Get(t.Context(), r)
	if err != nil || len(view.Fields) != 0 {
		t.Fatal("redaction did not omit typed metadata", err)
	}
	owner.profile = organization.TeamFieldsProfile{}
	owner.fields = nil
	view, err = s.Get(t.Context(), r)
	if err != nil || view.Profile != (organization.TeamFieldsProfile{}) || len(view.Fields) != 0 {
		t.Fatal("legacy team gained read defaults", err)
	}
	owner.profile = s.Profile()
	owner.beforeRead = func() { owner.view.Team.Version++ }
	if _, err := s.Get(t.Context(), r); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("changed team generation disclosed", err)
	}
}

func TestTeamFieldsClosedScalarFramingAndLegacyDescriptors(t *testing.T) {
	s, base, auth, owner, _ := teamFieldsFixture(t)
	input := organization.TeamFieldsInput{Profile: s.Profile(), Values: []identity.AttributeUpdate{{Name: "label", Value: orgString("Bound")}}}
	fields, err := input.FeatureFields()
	if err != nil || len(fields) != 6 || fields[0].Name != "team.fields.schema-id" || fields[4].Name != "team.fields.f0-name" || fields[5].Value.Text != "Bound" {
		t.Fatal("selected team scalars lost exact header/value binding", err)
	}
	legacy, err := (organization.OrganizationFieldsInput{Profile: s.Profile(), Values: input.Values}).FeatureFields()
	if err != nil || legacy[0].Name != "organization.fields.schema-id" || legacy[4].Name != "organization.fields.f0-name" || !reflect.DeepEqual(legacy[5].Value, fields[5].Value) {
		t.Fatal("existing organization field framing changed", err)
	}
	for _, op := range []organization.Operation{organization.CreateTeam, organization.UpdateTeam, organization.DeleteTeam} {
		if (organization.CommandInput{Operation: op}).Descriptor() != op.Descriptor() {
			t.Fatal("unselected legacy descriptor changed", op)
		}
	}
	for _, op := range []organization.Operation{organization.Update, organization.DeleteTeam} {
		if (organization.CommandInput{Operation: op, TeamFields: input}).Descriptor() != (identity.FeatureOperation{}) {
			t.Fatal("team metadata crossed unrelated command schema", op)
		}
	}
	if (organization.CommandInput{Operation: organization.UpdateTeam, TeamFields: input, OrganizationFields: organization.OrganizationFieldsInput{Profile: s.Profile()}}).Descriptor() != (identity.FeatureOperation{}) {
		t.Fatal("mixed resource profile accepted")
	}
	input.Values = []identity.AttributeUpdate{{Name: "label", Value: orgString(strings.Repeat("a", 4096))}, {Name: "other", Value: orgString(strings.Repeat("b", 4096))}}
	if _, err := input.FeatureFields(); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("header-inclusive field envelope exceeded", err)
	}
	owner.view.Team = organization.Team{}
	id, _ := identity.NewCommandID()
	create := organization.CreateTeamRequest{Authentication: auth, CommandID: id, OrganizationID: "org", TeamID: "raw-team", OrganizationVersion: 7, Name: "Raw", CorrelationID: "raw-team-fields"}
	command, err := base.PrepareCreateTeam(t.Context(), create)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := command.Input()
	if x.TeamFields.Profile != (organization.TeamFieldsProfile{}) || x.Descriptor() != organization.CreateTeam.Descriptor() {
		t.Fatal("raw team create implicitly selected fields")
	}
}

func TestTeamFieldsRejectsUnknownSchemaScopeAndUnsupportedInput(t *testing.T) {
	s, _, auth, owner, _ := teamFieldsFixture(t)
	id, _ := identity.NewCommandID()
	r := organization.TeamFieldsCreateRequest{CreateTeamRequest: organization.CreateTeamRequest{Authentication: auth, CommandID: id, OrganizationID: "org", TeamID: "engineering", OrganizationVersion: 7, Name: "Engineering", CorrelationID: "team-fields-input"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "unknown", Value: orgString("Value")}}}
	if _, err := s.PrepareCreate(t.Context(), r); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("undeclared metadata admitted", err)
	}
	r.Fields = []identity.AttributeUpdate{{Name: "label", Value: orgString("Value")}}
	r.SchemaVersion = 2
	if _, err := s.PrepareCreate(t.Context(), r); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("wrong schema version admitted", err)
	}
	r.SchemaVersion = 1
	r.Fields[0].Value.Scalar.Bool = true
	if _, err := s.PrepareCreate(t.Context(), r); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("inactive scalar arm admitted", err)
	}
	owner.view.Team = organization.Team{ID: "engineering", OrganizationID: "org", TenantID: "tenant-a", Name: "Engineering", Version: 2}
	read := organization.TeamReadRequest{Authentication: auth, OrganizationID: "org", TeamID: "foreign-team", CorrelationID: "team-fields-scope"}
	if _, err := s.Get(t.Context(), read); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("another child snapshot disclosed", err)
	}
	read.TeamID = "engineering"
	owner.profile.Fingerprint[0] ^= 1
	if _, err := s.Get(t.Context(), read); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("stored schema silently reinterpreted", err)
	}
	owner.profile = s.Profile()
	owner.view.Actor.Role = organization.RoleMember
	if _, err := s.Get(t.Context(), read); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("manager-only team read widened", err)
	}
}

func TestTeamFieldsProjectionCannotSubstituteSchemaAllowForTeamRead(t *testing.T) {
	s, base, auth, owner, policy := teamFieldsFixture(t)
	owner.view.Team = organization.Team{ID: "engineering", OrganizationID: "org", TenantID: "tenant-a", Name: "Engineering", Version: 2}
	owner.fields = []identity.AttributeUpdate{{Name: "label", Value: orgString("Metadata")}}
	policy.beforeReturn = func() {
		schema, _ := policy.last.Request.Resource.Attributes["identity.schema.id"].String()
		policy.outcome = authorization.Deny
		if schema == "team-profile" {
			policy.outcome = authorization.Allow
		}
	}
	r := organization.TeamReadRequest{Authentication: auth, OrganizationID: "org", TeamID: "engineering", CorrelationID: "team-fields-read-policy"}
	if _, err := base.GetTeam(t.Context(), r); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("fixture did not deny existing team read", err)
	}
	if _, err := s.Get(t.Context(), r); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("schema-specific allow replaced existing team read admission", err)
	}
}

func TestTeamFieldsSelectionRequiresExistingOwnerSupport(t *testing.T) {
	var declaration organization.TeamFieldsConfig
	teamFieldsFixture(t, func(c *organization.TeamFieldsConfig) { declaration = *c })
	base, _, _, owner, _ := policyFixture(t, organization.TeamConfig{Version: 1, MaximumTeams: 100, MaximumMembers: 100, LifecycleVersion: 1})
	if service, err := organization.NewTeamFieldsService(base, declaration); !errors.Is(err, organization.ErrUnavailable) || service != nil || owner.reads != 0 {
		t.Fatal("selected fields fell back to raw repository", err)
	}
	if service, err := organization.NewTeamFieldsService(nil, declaration); !errors.Is(err, organization.ErrInvalidInput) || service != nil {
		t.Fatal("missing owner accepted", err)
	}
}
