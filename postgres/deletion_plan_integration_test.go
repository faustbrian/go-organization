//go:build integration

package postgres_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func deletionPlanFixture(t *testing.T) *ownerFixture {
	t.Helper()
	const archiveRestoreProfile, selectedDeletionProofTarget = true, true
	f := newOwnerFixture(t, archiveRestoreProfile, selectedDeletionProofTarget)
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("deletion_plan_original_input")
	if err != nil {
		t.Fatal(err)
	}
	history, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: f.history, Version: 320}, Version: 321}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	plans, err := (organizationpg.DeletionPlanIndexMigrationSource{Version: 350, LookupVersion: 351}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(append(history[len(f.history):], plans...)), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(f.ctx); err != nil {
		t.Fatal(err)
	}
	return f
}

func nativeDeletionPlanService(t *testing.T, f *ownerFixture) *organizationpg.DeletionPlanService {
	t.Helper()
	primary, err := passwordpg.NewActionPrimarySource(f.proofOwner, passwordpg.ActionPrimaryConfig{Action: string(organization.Delete), Audience: transferAudience, MaximumAge: 15 * time.Minute, Transport: session.CredentialBearer})
	if err != nil {
		t.Fatal(err)
	}
	profile := organization.DeletionPreparationConfig{Version: 1, ProofAudience: transferAudience, ConsumerManifestVersion: "native-plan-v1"}
	for _, consumer := range organization.OrganizationDeletionConsumers() {
		if !slices.Contains(f.uninstalled, consumer) {
			profile.Consumers = append(profile.Consumers, organization.NewDeletionConsumerContract(consumer, 1))
		}
	}
	s, err := organizationpg.NewDeletionPlanService(f.ctx, slugNativeOperationService(t, f.service), organizationpg.DeletionPlanConfig{Profile: profile, Primary: primary})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDeletionPlanNativeOriginalCustodyAndReadOnlyDenial(t *testing.T) {
	f := deletionPlanFixture(t)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	f.add(t, tenant, "member", organization.RoleMember, 1)
	archive := lifecycleCommand(t, f, tenant, organization.Archive)
	commitRole(t, f.orgFixture, archive, nil)
	view := lifecycleSnapshot(t, f, tenant)
	cascade, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("original-organization-deletion-plan"))
	if err != nil {
		t.Fatal(err)
	}
	r := organizationpg.DeletionPlanRequest{Authentication: f.auth(tenant, "owner"), IdempotencyKey: key, Key: organization.DeletionPlanKey{TenantID: identity.TenantID(tenant), OrganizationID: metadataOrganization, CascadeID: cascade, Generation: 1}, OrganizationVersion: view.Organization.Version, CorrelationID: "native-plan", Proof: issueLifecycleProof(t, f.ctx, f.proofOwner, f.auth(tenant, "owner"), identity.UserID(transferUser("owner")), 1, organization.Delete)}
	service := nativeDeletionPlanService(t, f)
	if _, found, err := service.ReadOriginal(f.ctx, r); err != nil || found {
		t.Fatal("read-only absence allocated original input", err)
	}
	retained, err := service.Retain(f.ctx, r)
	if err != nil {
		t.Fatal("actual original plan retention", err)
	}
	binding, plan, err := retained.Original()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := plan.Spec()
	if err != nil || spec.Key != r.Key || spec.OrganizationVersion != view.Organization.Version || spec.ProfileVersion != 1 || spec.ConsumerManifestVersion != "native-plan-v1" {
		t.Fatal("retention changed original selected plan", err)
	}
	var archiveTime time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT lifecycle_changed_at FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, tenant, string(metadataOrganization)).Scan(&archiveTime); err != nil || !archiveTime.Equal(spec.ArchivedAt) {
		t.Fatal("plan did not retain actual native archive time", err)
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var originalCiphertext []byte
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT request_preparation_ciphertext FROM identity.request_key_mappings WHERE command_id=$1 AND route_id='identity.organization.deletion-plan'`, raw).Scan(&originalCiphertext); err != nil {
		t.Fatal("original plan was not durably retained by existing owner", err)
	}
	defer clear(originalCiphertext)
	for _, invoke := range []func() (organizationpg.DeletionPlanCustody, error){
		func() (organizationpg.DeletionPlanCustody, error) {
			return nativeDeletionPlanService(t, f).Retain(f.ctx, r)
		},
		func() (organizationpg.DeletionPlanCustody, error) {
			got, found, err := nativeDeletionPlanService(t, f).ReadOriginal(f.ctx, r)
			if !found && err == nil {
				t.Fatal("reconstructed reader lost original mapping")
			}
			return got, err
		},
	} {
		got, err := invoke()
		if err != nil {
			t.Fatal("reconstructed original plan", err)
		}
		b, p, err := got.Original()
		if err != nil || b != binding || p.Digest() != plan.Digest() {
			t.Fatal("retry replaced original plan or binding", err)
		}
	}
	changed := r
	changed.Key.Generation++
	if _, err = service.Retain(f.ctx, changed); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("same-key plan generation was replaced", err)
	}
	foreign := r
	foreign.Authentication = f.auth(tenant, "member")
	if _, _, err = service.ReadOriginal(f.ctx, foreign); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("non-owner read original deletion plan", err)
	}
	denied := r
	denied.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("denied-organization-deletion-plan"))
	if err != nil {
		t.Fatal(err)
	}
	denied.Proof = r.Proof
	denied.Proof.Action = string(organization.Restore)
	if _, err = service.Retain(f.ctx, denied); err == nil {
		t.Fatal("wrong original action authenticated deletion plan")
	}
	var mappingCount, journals, effects int
	var unused bool
	var currentCiphertext []byte
	if err = f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings WHERE route_id='identity.organization.deletion-plan'),(SELECT count(*) FROM identity.commands WHERE purpose='identity.organization.delete'),(SELECT count(*) FROM organization.command_effects WHERE operation='identity.organization.delete'),(SELECT consumed_command_id IS NULL FROM identity_password.reauthentication_records WHERE proof_id=$1),(SELECT request_preparation_ciphertext FROM identity.request_key_mappings WHERE command_id=$2)`, string(r.Proof.Proof.ID), raw).Scan(&mappingCount, &journals, &effects, &unused, &currentCiphertext); err != nil {
		t.Fatal(err)
	}
	defer clear(currentCiphertext)
	if mappingCount != 1 || journals != 0 || effects != 0 || !unused || !bytes.Equal(originalCiphertext, currentCiphertext) {
		t.Fatal("plan retention mutated domain/proof/journal or replaced original custody")
	}
	if after := lifecycleSnapshot(t, f, tenant); after.Organization != view.Organization || after.LifecycleState != organization.LifecycleArchived {
		t.Fatal("custody was mistaken for deletion admission")
	}
}
