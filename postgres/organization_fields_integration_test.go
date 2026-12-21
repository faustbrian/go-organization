//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func organizationFieldsFixture(t *testing.T) *orgFixture {
	t.Helper()
	f := newOrgFixture(t, organizationpg.OrganizationFieldsMigrationSource{Version: 305})
	f.organizationFields = &organization.OrganizationFieldsConfig{
		Schema: identity.AttributeSchema{ID: "ordinary-organization", Version: 1, Fields: []identity.FieldPolicy{{Name: "label", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}, {Name: "enabled", Kind: identity.AttributeBool, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}}},
		Normalize: func(_ context.Context, _ identity.NormalizationPolicy, v identity.AttributeScalar) (identity.AttributeScalar, error) {
			return v, nil
		}, Validate: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
		Redact: func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{VisibleFields: in.Fields, PolicyID: "organization", PolicyVersion: 1, Reason: "visible"}, nil
		}, RedactionReasons: []identity.PolicyReason{"visible"},
	}
	f.organizationFields.Schema.Fields = append(f.organizationFields.Schema.Fields, identity.FieldPolicy{Name: "counter", Kind: identity.AttributeInt64, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1, Default: identity.AttributeValue{Kind: identity.AttributeInt64, Scalar: identity.AttributeScalar{Kind: identity.AttributeInt64}}})
	f.compose(t)
	return f
}

func fieldText(v string) identity.AttributeValue {
	return identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: v}}
}

func TestNativeOrganizationFieldsOrdinaryRoundTripAndReplay(t *testing.T) {
	f := organizationFieldsFixture(t)
	tenant := "org-test-basic"
	r := organization.OrganizationFieldsCreateRequest{CreateRequest: organization.CreateRequest{Authentication: f.auth(tenant, "owner"), CommandID: commandID(t), ID: metadataOrganization, Slug: "example", Name: "Example", CorrelationID: "typed-create"}, SchemaVersion: 1,
		Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("Engineering")}, {Name: "enabled", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool}}}}}
	p, err := f.service.PrepareCreateFields(f.ctx, r, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := f.service.Execute(f.ctx, p)
		if err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted || got.Receipt.Feature.AfterVersion != 1 {
			var effects, profiles int
			_ = f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.command_effects),(SELECT count(*) FROM organization.field_profiles)`).Scan(&effects, &profiles)
			t.Fatalf("typed create/replay: outcome=%v effects=%d profiles=%d feature=%+v err=%v", got.Receipt.Outcome, effects, profiles, got.Receipt.Feature, err)
		}
	}
	read := organization.ReadRequest{Authentication: r.Authentication, OrganizationID: r.ID, CorrelationID: "typed-get"}
	view, err := f.service.GetOrganizationFields(f.ctx, read)
	if err != nil || len(view.Fields) != 3 || view.Fields[0].Value.Scalar.String != "Engineering" || view.Fields[1].Value.Scalar.Bool || view.Fields[2].Value.Kind != identity.AttributeInt64 || view.Fields[2].Value.Scalar.Int64 != 0 {
		t.Fatal("native typed read or false presence", err)
	}
	update := organization.OrganizationFieldsUpdateRequest{UpdateRequest: organization.UpdateRequest{Authentication: r.Authentication, CommandID: commandID(t), OrganizationID: r.ID, OrganizationVersion: 1, Name: r.Name, Slug: r.Slug, CorrelationID: "typed-update"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("Platform")}}}
	prepared, err := f.service.PrepareUpdateFields(f.ctx, update, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got, err := f.service.Execute(f.ctx, prepared)
		if err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted || got.Receipt.Feature.AfterVersion != 2 {
			t.Fatal("field-only update/replay", err)
		}
	}
	view, err = f.service.GetOrganizationFields(f.ctx, read)
	if err != nil || view.Organization.Version != 2 || view.Organization.Name != r.Name || len(view.Fields) != 3 || view.Fields[0].Value.Scalar.String != "Platform" {
		t.Fatal("field-only update changed/cleared ordinary metadata", err)
	}
	recovery, err := prepared.Recovery()
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.service.Recover(f.ctx, r.Authentication, recovery)
	if err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted || got.Receipt.Binding != recovery.Binding {
		t.Fatal("typed historical recovery", err)
	}
	update.CommandID = commandID(t)
	update.OrganizationVersion = 2
	if _, err := f.service.PrepareUpdateFields(f.ctx, update, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("typed true no-op admitted", err)
	}
	f.add(t, tenant, "member", organization.RoleMember, 2)
	memberRead := read
	memberRead.Authentication = f.auth(tenant, "member")
	if view, err := f.service.GetOrganizationFields(f.ctx, memberRead); err != nil || len(view.Fields) != 3 || view.Organization.Version != 3 {
		t.Fatal("existing current-member read authority was narrowed", err)
	}
	update.Authentication = f.auth(tenant, "member")
	update.OrganizationVersion = 3
	update.Fields[0].Value = fieldText("forbidden")
	if _, err := f.service.PrepareUpdateFields(f.ctx, update, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("ordinary member field mutation admitted", err)
	}
	var updates int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.command_effects WHERE tenant_id=$1 AND operation='identity.organization.update'`, tenant).Scan(&updates); err != nil || updates != 1 {
		t.Fatal("typed replay duplicated effects", err)
	}
}

func TestNativeOrganizationFieldsRollbackUsesOriginalWork(t *testing.T) {
	f := organizationFieldsFixture(t)
	request := organization.OrganizationFieldsCreateRequest{CreateRequest: organization.CreateRequest{Authentication: f.auth("org-test-basic", "owner"), CommandID: commandID(t), ID: metadataOrganization, Name: "Example", Slug: "example", CorrelationID: "field-rollback-create"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("original")}}}
	prepared, err := f.service.PrepareCreateFields(f.ctx, request, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.service.Execute(f.ctx, prepared); err != nil || got.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal(err)
	}
	update := organization.OrganizationFieldsUpdateRequest{UpdateRequest: organization.UpdateRequest{Authentication: request.Authentication, CommandID: commandID(t), OrganizationID: request.ID, OrganizationVersion: 1, Name: request.Name, Slug: request.Slug, CorrelationID: "field-rollback-update"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("not-committed")}}}
	prepared, err = f.service.PrepareUpdateFields(f.ctx, update, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION organization.reject_field_effect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic field rollback'; END $$; CREATE TRIGGER reject_field_effect BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION organization.reject_field_effect()`); err != nil {
		t.Fatal(err)
	}
	if got, err := f.service.Execute(f.ctx, prepared); err == nil || got.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("native effect failure did not report original rollback", err)
	}
	view, err := f.service.GetOrganizationFields(f.ctx, organization.ReadRequest{Authentication: request.Authentication, OrganizationID: request.ID, CorrelationID: "field-rollback-read"})
	if err != nil || view.Organization.Version != 1 || len(view.Fields) != 2 || view.Fields[0].Value.Scalar.String != "original" {
		t.Fatal("field/version escaped sole Work rollback", err)
	}
}
