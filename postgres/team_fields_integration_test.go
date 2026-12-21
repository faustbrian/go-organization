//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

type teamFieldsDenialPolicy struct {
	field                     string
	schemaRead, canonicalRead bool
}

func (p teamFieldsDenialPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	field, _ := c.Request.Resource.Attributes["identity.field"].String()
	schema, _ := c.Request.Resource.Attributes["identity.schema.id"].String()
	if p.field != "" && field == p.field || c.Request.Action == authorization.Action(organization.GetTeam) && (p.schemaRead && schema == "ordinary-team" || p.canonicalRead && schema == "") {
		return authorization.Decision{Outcome: authorization.Deny, Revision: 1}, nil
	}
	return (fixturePolicy{}).Decide(ctx, c)
}

func teamFieldsFixture(t *testing.T) *orgFixture {
	t.Helper()
	f := newOrgFixture(t, organizationpg.TeamMigrationSource{Version: 303}, organizationpg.TeamLifecycleMigrationSource{Version: 304}, organizationpg.TeamFieldsMigrationSource{Version: 305})
	f.teams = organization.TeamConfig{Version: 1, MaximumTeams: 1000, MaximumMembers: 10, LifecycleVersion: 1}
	fields := []identity.FieldPolicy{}
	for _, spec := range []struct {
		name string
		kind identity.AttributeKind
	}{{"label", identity.AttributeString}, {"enabled", identity.AttributeBool}, {"counter", identity.AttributeInt64}, {"internal", identity.AttributeString}, {"restricted", identity.AttributeString}} {
		field := identity.FieldPolicy{Name: spec.name, Kind: spec.kind, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}
		if spec.kind != identity.AttributeString {
			field.Default = identity.AttributeValue{Kind: spec.kind, Scalar: identity.AttributeScalar{Kind: spec.kind}}
		}
		if spec.name == "internal" {
			field.OutputPermission = identity.FieldDenied
		}
		if spec.name == "restricted" {
			field.InputPermission = identity.FieldDenied
		}
		fields = append(fields, field)
	}
	f.teamFields = &organization.TeamFieldsConfig{Schema: identity.AttributeSchema{ID: "ordinary-team", Version: 1, Fields: fields},
		Normalize: func(_ context.Context, _ identity.NormalizationPolicy, v identity.AttributeScalar) (identity.AttributeScalar, error) {
			return v, nil
		},
		Validate: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
		Redact: func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			return identity.RedactionPolicyDecision{VisibleFields: in.Fields, PolicyID: "organization", PolicyVersion: 1, Reason: "visible"}, nil
		}, RedactionReasons: []identity.PolicyReason{"visible"},
	}
	f.compose(t)
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("team_fields_operation")
	if err != nil {
		t.Fatal(err)
	}
	history, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: f.history, Version: 320}, Version: 321}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(history[len(f.history):]), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(f.ctx); err != nil {
		t.Fatal(err)
	}
	return f
}

func teamFieldsKey(t *testing.T, value string) identity.IdempotencyKey {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func teamFieldsCreateRequest(t *testing.T, f *orgFixture, version uint64) organization.TeamFieldsCreateOperationRequest {
	t.Helper()
	return organization.TeamFieldsCreateOperationRequest{CreateTeamOperationRequest: organization.CreateTeamOperationRequest{Authentication: f.auth("org-test-basic", "owner"), IdempotencyKey: teamFieldsKey(t, "team-fields-create"), OrganizationID: metadataOrganization, TeamID: "engineering", OrganizationVersion: version, Name: "Engineering", CorrelationID: "team-fields-create"}, SchemaVersion: 1,
		Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("Engineering")}, {Name: "internal", Value: fieldText("hidden")}}}
}

func TestNativeTeamFieldsOriginalKeyRoundTripAndDenial(t *testing.T) {
	f := teamFieldsFixture(t)
	tenant := "org-test-basic"
	f.create(t, tenant)
	committedTeam(t, f, createTeam(t, f, tenant, "legacy", 1))
	read := organization.TeamReadRequest{Authentication: f.auth(tenant, "owner"), OrganizationID: metadataOrganization, TeamID: "legacy", CorrelationID: "team-fields-read"}
	if view, err := f.service.GetTeamFields(f.ctx, read); err != nil || len(view.Fields) != 0 || view.Team.ID != "legacy" {
		t.Fatal("selected read did not preserve legacy absence", err)
	}
	r := teamFieldsCreateRequest(t, f, 2)
	build := func() *organizationpg.OperationService { return slugNativeOperationService(t, f.service) }
	original, err := build().CreateTeamFields(f.ctx, r, "127.0.0.1")
	if err != nil || original.Receipt.Outcome != identity.CommitOutcomeCommitted || original.Receipt.Binding.SchemaID != "organization-team-fields" || original.Receipt.Feature.AfterVersion != 3 {
		t.Fatalf("selected original-key create: %+v %v", original.Receipt, err)
	}
	r.CorrelationID = "reconstructed"
	for range 2 {
		got, err := build().CreateTeamFields(f.ctx, r, "127.0.0.1")
		if err != nil || !reflect.DeepEqual(got, original) {
			t.Fatal("typed create retry lost original", err)
		}
	}
	changed := r
	changed.Fields = []identity.AttributeUpdate{{Name: "label", Value: fieldText("Changed")}}
	if _, err := build().CreateTeamFields(f.ctx, changed, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("changed original scalar intent admitted", err)
	}
	read.TeamID = r.TeamID
	view, err := build().GetTeamFields(f.ctx, read)
	if err != nil || view.Team.Version != 1 || view.Organization.Version != 3 || len(view.Fields) != 3 || view.Fields[0].Value.Scalar.String != "Engineering" || view.Fields[1].Value.Scalar.Bool || view.Fields[2].Value.Scalar.Int64 != 0 {
		t.Fatal("typed primary projection/default zero/false/redaction differs", err, view)
	}
	update := organization.TeamFieldsUpdateOperationRequest{UpdateTeamOperationRequest: organization.UpdateTeamOperationRequest{Authentication: r.Authentication, IdempotencyKey: teamFieldsKey(t, "team-fields-update"), OrganizationID: r.OrganizationID, TeamID: r.TeamID, OrganizationVersion: 3, TeamVersion: 1, Name: r.Name, CorrelationID: "team-fields-update"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("Platform")}}}
	updated, err := build().UpdateTeamFields(f.ctx, update, "127.0.0.1")
	if err != nil || updated.Receipt.Outcome != identity.CommitOutcomeCommitted || updated.Receipt.Feature.BeforeVersion != 3 || updated.Receipt.Feature.AfterVersion != 4 {
		t.Fatal("field-only update", err)
	}
	for range 2 {
		got, err := build().UpdateTeamFields(f.ctx, update, "127.0.0.1")
		if err != nil || !reflect.DeepEqual(got, updated) {
			t.Fatal("field-only original replay", err)
		}
	}
	if got, err := build().RecoverOperation(f.ctx, organization.OperationRecoveryRequest{Authentication: r.Authentication, Binding: updated.Receipt.Binding}); err != nil || !reflect.DeepEqual(got, updated) {
		t.Fatal("exact selected original recovery", err)
	}
	view, err = build().GetTeamFields(f.ctx, read)
	if err != nil || view.Team.Version != 2 || view.Organization.Version != 4 || view.Team.Name != r.Name || len(view.Fields) != 3 || view.Fields[0].Value.Scalar.String != "Platform" {
		t.Fatal("field-only update lost name, omitted fields or epochs", err)
	}
	update.IdempotencyKey = teamFieldsKey(t, "team-fields-noop")
	update.OrganizationVersion, update.TeamVersion = 4, 2
	if _, err := build().UpdateTeamFields(f.ctx, update, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("true selected noop admitted", err)
	}
	if _, err := f.service.PrepareUpdateTeam(f.ctx, organization.UpdateTeamRequest{Authentication: r.Authentication, CommandID: commandID(t), OrganizationID: r.OrganizationID, TeamID: r.TeamID, OrganizationVersion: 4, TeamVersion: 2, Name: r.Name, CorrelationID: "raw-noop"}, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("raw noop changed", err)
	}
	for _, policy := range []teamFieldsDenialPolicy{{field: "label"}, {schemaRead: true}, {canonicalRead: true}} {
		config := f.configuration
		config.Authorization = policy
		service, err := organizationpg.NewService(f.participant, config)
		if err != nil {
			t.Fatal(err)
		}
		if policy.field != "" {
			denied := organization.TeamFieldsUpdateRequest{UpdateTeamRequest: organization.UpdateTeamRequest{Authentication: r.Authentication, CommandID: commandID(t), OrganizationID: r.OrganizationID, TeamID: r.TeamID, OrganizationVersion: 4, TeamVersion: 2, Name: r.Name, CorrelationID: "field-policy-denied"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("denied")}}}
			if _, err := service.PrepareUpdateTeamFields(f.ctx, denied, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) {
				t.Fatal("per-field write denial ignored", err)
			}
		} else if _, err := service.GetTeamFields(f.ctx, read); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("schema/canonical team read denial ignored", err)
		}
	}
	for _, field := range []identity.AttributeUpdate{{Name: "restricted", Value: fieldText("denied")}, {Name: "unknown", Value: fieldText("denied")}} {
		denied := update
		denied.IdempotencyKey = teamFieldsKey(t, "team-fields-denied-"+field.Name)
		denied.Fields = []identity.AttributeUpdate{field}
		if result, err := build().UpdateTeamFields(f.ctx, denied, "127.0.0.1"); err == nil || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("denied field acquired effect", field.Name, err)
		}
	}
	stale := update
	stale.IdempotencyKey = teamFieldsKey(t, "team-fields-stale")
	stale.OrganizationVersion, stale.TeamVersion = 3, 1
	stale.Fields = []identity.AttributeUpdate{{Name: "label", Value: fieldText("stale")}}
	if _, err := build().UpdateTeamFields(f.ctx, stale, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("stale team/org epochs admitted", err)
	}
	f.add(t, tenant, "member", organization.RoleMember, 4)
	memberRead := read
	memberRead.Authentication = f.auth(tenant, "member")
	if _, err := build().GetTeamFields(f.ctx, memberRead); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("non-manager selected team read admitted", err)
	}
	denied := update
	denied.Authentication = memberRead.Authentication
	denied.OrganizationVersion = 5
	denied.IdempotencyKey = teamFieldsKey(t, "team-fields-member")
	denied.Fields = []identity.AttributeUpdate{{Name: "label", Value: fieldText("denied")}}
	if _, err := build().UpdateTeamFields(f.ctx, denied, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("non-manager selected update admitted", err)
	}
	var effects, values int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.command_effects WHERE tenant_id=$1 AND operation='identity.organization.team.update'),(SELECT count(*) FROM organization.team_field_values WHERE tenant_id=$1 AND team_id='engineering')`, tenant).Scan(&effects, &values); err != nil || effects != 1 || values != 4 {
		t.Fatal("replay duplicated effects or lost denied-output storage", err, effects, values)
	}
	deleted, err := f.service.PrepareDeleteTeam(f.ctx, organization.DeleteTeamRequest{Authentication: r.Authentication, CommandID: commandID(t), OrganizationID: r.OrganizationID, TeamID: r.TeamID, OrganizationVersion: 5, TeamVersion: 2, CorrelationID: "team-fields-existing-delete"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	committedTeam(t, f, deleted)
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.team_field_profiles WHERE tenant_id=$1 AND team_id='engineering'),(SELECT count(*) FROM organization.team_field_values WHERE tenant_id=$1 AND team_id='engineering')`, tenant).Scan(&effects, &values); err != nil || effects != 0 || values != 0 {
		t.Fatal("existing team delete blocked or retained typed metadata", err, effects, values)
	}
	if _, err := build().GetTeamFields(f.ctx, read); err == nil {
		t.Fatal("deleted team disclosed fields")
	}
}
