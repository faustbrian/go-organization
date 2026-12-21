//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestOrganizationFieldsOriginalKeyOperations(t *testing.T) {
	// Local isolated runners can bind the configured listener to their owned
	// cluster before this fixture creates databases or cluster-wide audit roles.
	if expected := os.Getenv("GOLIB_ORGANIZATION_TEST_OWNED_PGDATA"); expected != "" {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		connection, err := pgx.Connect(ctx, os.Getenv("GOLIB_ORGANIZATION_TEST_POSTGRES_DSN"))
		if err != nil {
			t.Fatal("owned fixture verification could not connect")
		}
		var actual string
		err = connection.QueryRow(ctx, "SHOW data_directory").Scan(&actual)
		_ = connection.Close(ctx)
		if err != nil || actual != expected {
			t.Fatal("configured fixture is not the expected owned cluster")
		}
	}
	f := organizationFieldsFixture(t)
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("typed_field_operations")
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
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal(err)
	}
	query := kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}
	keys, err := kernel.NewRequestKeyConfig("typed-field-operations", [32]byte{0x51}, query)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := organizationpg.NewOperationCustodyConfig("typed", map[string][]byte{"typed": bytes.Repeat([]byte{0x52}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	allocations := 0
	build := func() *organizationpg.OperationService {
		s, err := organizationpg.NewOperationService(f.service, organizationpg.OperationServiceConfig{ConfigurationID: "typed-field-operations", Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x53}}, QueryPolicy: &query, AdmissionPolicy: &query}, RequestKeys: keys, Custody: custody, NewOrganizationID: func(context.Context) (organization.ID, error) { allocations++; return metadataOrganization, nil }})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	key := func(value string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	r := organization.OrganizationFieldsCreateOperationRequest{CreateOperationRequest: organization.CreateOperationRequest{Authentication: f.auth("org-test-basic", "owner"), IdempotencyKey: key("typed-original-create"), Name: "Example", Slug: "example", CorrelationID: "typed-original"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("Engineering")}, {Name: "enabled", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool}}}}}
	original, err := build().CreateFields(f.ctx, r, "127.0.0.1")
	if err != nil || original.Receipt.Outcome != identity.CommitOutcomeCommitted || original.Receipt.Binding.SchemaID != "organization-fields" {
		t.Fatalf("typed original create: %+v %v", original.Receipt, err)
	}
	r.CorrelationID = "later-attempt"
	got, err := build().CreateFields(f.ctx, r, "127.0.0.1")
	if err != nil || !reflect.DeepEqual(got, original) || allocations != 1 {
		t.Fatalf("exact original create replay: allocations=%d %v", allocations, err)
	}
	changed := r
	changed.Fields = []identity.AttributeUpdate{{Name: "label", Value: fieldText("Changed")}}
	if _, err := build().CreateFields(f.ctx, changed, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("changed typed intent accepted", err)
	}
	changed.Fields = r.Fields[:1]
	if _, err := build().CreateFields(f.ctx, changed, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("explicit false collapsed into omission", err)
	}
	if _, err := build().Create(f.ctx, r.CreateOperationRequest, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("typed original reinterpreted as legacy", err)
	}
	u := organization.OrganizationFieldsUpdateOperationRequest{UpdateOperationRequest: organization.UpdateOperationRequest{Authentication: r.Authentication, IdempotencyKey: key("typed-original-update"), OrganizationID: original.OrganizationID, OrganizationVersion: 1, Name: r.Name, Slug: r.Slug, CorrelationID: "typed-update"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("Platform")}}}
	updated, err := build().UpdateFields(f.ctx, u, "127.0.0.1")
	if err != nil || updated.Receipt.Outcome != identity.CommitOutcomeCommitted || updated.Receipt.Feature.AfterVersion != 2 {
		t.Fatal("typed field-only update", err)
	}
	u.CorrelationID = "later-update"
	got, err = build().UpdateFields(f.ctx, u, "127.0.0.1")
	if err != nil || !reflect.DeepEqual(got, updated) {
		t.Fatal("exact original update replay", err)
	}
	u.Fields = []identity.AttributeUpdate{{Name: "enabled", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool}}}}
	if _, err := build().UpdateFields(f.ctx, u, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("changed update intent accepted", err)
	}
	for _, out := range []organization.StoreResult{original, updated} {
		got, err := build().RecoverOperation(f.ctx, organization.OperationRecoveryRequest{Authentication: r.Authentication, Binding: out.Receipt.Binding})
		if err != nil || !reflect.DeepEqual(got, out) {
			t.Fatal("typed receipt recovery rejected", err)
		}
	}
	read := organization.ReadRequest{Authentication: r.Authentication, OrganizationID: original.OrganizationID, CorrelationID: "typed-view"}
	view, err := build().GetOrganizationFields(f.ctx, read)
	if err != nil || view.Organization.Version != 2 || len(view.Fields) != 3 || view.Fields[0].Value.Scalar.String != "Platform" || view.Fields[1].Value.Scalar.Bool || view.Fields[2].Value.Scalar.Int64 != 0 {
		t.Fatal("selected field view", err)
	}
	legacy := organization.UpdateOperationRequest{Authentication: r.Authentication, IdempotencyKey: key("legacy-after-typed"), OrganizationID: original.OrganizationID, OrganizationVersion: 2, Name: "Legacy", Slug: r.Slug, CorrelationID: "legacy"}
	legacyResult, err := build().Update(f.ctx, legacy, "127.0.0.1")
	if err != nil || legacyResult.Receipt.Binding.SchemaID != "organization-membership" {
		t.Fatal("legacy update semantics changed", err)
	}
	got, err = build().Update(f.ctx, legacy, "127.0.0.1")
	if err != nil || !reflect.DeepEqual(got, legacyResult) {
		t.Fatal("legacy replay changed", err)
	}
	u.OrganizationVersion = 3
	u.IdempotencyKey = key("denied-typed-update")
	u.Authentication = f.auth("org-test-basic", "member")
	if _, err := build().UpdateFields(f.ctx, u, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("nonmember typed mutation accepted", err)
	}
	var effects int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.command_effects`).Scan(&effects); err != nil || effects != 3 {
		t.Fatalf("replay/denial added effects: count=%d err=%v", effects, err)
	}
}
