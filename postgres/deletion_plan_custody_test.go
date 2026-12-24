package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// This proves native codec/scope behavior only. The PostgreSQL witness must
// separately prove that the original coordinator actually retained these bytes.
func TestDeletionPlanCustodyRetainsOnlyExactOriginalPlan(t *testing.T) {
	crypto, binding, record, profile := deletionCustodyFixture(t)
	wire, err := sealDeletionPlan(t.Context(), crypto, "key", "deployment", binding, record, profile)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(wire)
	got, err := openDeletionPlan(t.Context(), crypto, "deployment", binding, wire, record.Plan.Key, record.Plan.OrganizationVersion, profile)
	if err != nil || got.Binding != record.Binding || got.Plan.Digest() != mustDeletionPlan(t, record.Plan).Digest() {
		t.Fatal("original plan was not reconstructed unchanged", err)
	}
	for name, change := range map[string]func(*kernel.RequestKeyPreparationBinding){
		"tenant": func(b *kernel.RequestKeyPreparationBinding) { b.Scope.TenantID = "other" },
		"actor":  func(b *kernel.RequestKeyPreparationBinding) { b.Scope.ActorID = "other" },
		"command": func(b *kernel.RequestKeyPreparationBinding) {
			b.Admission.CommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(make([]byte, 16)))
		},
		"intent": func(b *kernel.RequestKeyPreparationBinding) { b.IntentDigest[0]++ },
		"owner":  func(b *kernel.RequestKeyPreparationBinding) { b.Feature.Contributor.Version++ },
		"policy": func(b *kernel.RequestKeyPreparationBinding) { b.PolicyVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			foreign := binding
			change(&foreign)
			if result, err := openDeletionPlan(t.Context(), crypto, "deployment", foreign, wire, record.Plan.Key, 4, profile); err == nil || result.Binding.CommandID != "" {
				t.Fatal("foreign original context disclosed a plan")
			}
		})
	}
	foreignKey := record.Plan.Key
	foreignKey.Generation++
	if _, err := openDeletionPlan(t.Context(), crypto, "deployment", binding, wire, foreignKey, 4, profile); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("same-key different generation accepted", err)
	}
	if _, err := openDeletionPlan(t.Context(), crypto, "deployment", binding, wire, record.Plan.Key, 5, profile); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("same-key different organization version accepted", err)
	}
	changed := profile
	changed.ConsumerManifestVersion = "replacement"
	if _, err := openDeletionPlan(t.Context(), crypto, "deployment", binding, wire, record.Plan.Key, 4, changed); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("original plan silently adopted replacement manifest", err)
	}
	if _, err := openDeletionPlan(t.Context(), crypto, "other-deployment", binding, wire, record.Plan.Key, 4, profile); err == nil {
		t.Fatal("foreign deployment opened original plan")
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := openDeletionPlan(stopped, crypto, "deployment", binding, wire, record.Plan.Key, 4, profile); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled reader returned original custody", err)
	}
}

func TestDeletionPlanServiceDoesNotManufactureCustodyOrDeletion(t *testing.T) {
	for _, service := range []*DeletionPlanService{nil, {}} {
		if got, err := service.Retain(t.Context(), DeletionPlanRequest{}); !errors.Is(err, organization.ErrInvalidInput) || got.state != nil {
			t.Fatal("missing owner manufactured original plan", err)
		}
		if got, found, err := service.ReadOriginal(t.Context(), DeletionPlanRequest{}); !errors.Is(err, organization.ErrInvalidInput) || found || got.state != nil {
			t.Fatal("missing owner disclosed original plan", err)
		}
	}
	if _, _, err := (DeletionPlanCustody{}).Original(); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("zero custody manufactured a plan", err)
	}
	for _, value := range []any{DeletionPlanCustody{}, DeletionPlanService{}, DeletionPlanConfig{Profile: organization.DeletionPreparationConfig{ConsumerManifestVersion: "private-marker"}}} {
		if _, err := json.Marshal(value); !errors.Is(err, organization.ErrSensitiveSerialization) {
			t.Fatal("implicit custody export", err)
		}
		if output := fmt.Sprintf("%#v", value); !strings.Contains(output, "redacted") || strings.Contains(output, "private-marker") {
			t.Fatal("implicit custody diagnostics exposed configuration")
		}
	}
}

func TestDeletionPlanIntentBindsFullSelectedManifestWithinNativeBounds(t *testing.T) {
	_, _, record, profile := deletionCustodyFixture(t)
	s := &DeletionPlanService{operations: &operationServiceState{config: OperationServiceConfig{ConfigurationID: "deployment"}}, config: DeletionPlanConfig{Profile: profile}}
	r := DeletionPlanRequest{Key: record.Plan.Key, OrganizationVersion: record.Plan.OrganizationVersion}
	base, err := s.intent(r)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := base.Fields()
	s.config.Profile.Consumers = append([]organization.DeletionConsumerContract(nil), profile.Consumers...)
	s.config.Profile.Consumers[0].Version++
	changed, err := s.intent(r)
	if err != nil {
		t.Fatal(err)
	}
	fields, _ := changed.Fields()
	if reflect.DeepEqual(original, fields) {
		t.Fatal("consumer contract replacement reused original intent")
	}
	for len(s.config.Profile.Consumers) < 128 {
		s.config.Profile.Consumers = append(s.config.Profile.Consumers, organization.DeletionConsumerContract{ID: fmt.Sprintf("extension-%03d", len(s.config.Profile.Consumers)), Version: 1})
	}
	if _, err := s.intent(r); err != nil {
		t.Fatal("bounded manifest overflowed native scalar count", err)
	}
}

func mustDeletionPlan(t *testing.T, spec organization.DeletionPlanSpec) organization.DeletionPlan {
	t.Helper()
	p, err := organization.NewDeletionPlan(spec)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func deletionCustodyFixture(t *testing.T) (*envelope.Service, kernel.RequestKeyPreparationBinding, deletionPlanRecord, organization.DeletionPreparationConfig) {
	t.Helper()
	provider, err := keyring.New(map[string][]byte{"key": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	id := base64.RawURLEncoding.EncodeToString([]byte("original-command"))
	op := organization.RetainDeletionPlan.Descriptor()
	binding := identity.CommandBinding{CommandID: identity.CommandID(id), TenantID: "tenant", UserID: "owner", ActorID: "owner", ActorKind: authorization.SubjectUser, RecordID: "organization", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "original"}
	profile := organization.DeletionPreparationConfig{Version: 1, ProofAudience: "organization-action", ConsumerManifestVersion: "manifest-v1"}
	for _, consumer := range organization.OrganizationDeletionConsumers() {
		profile.Consumers = append(profile.Consumers, organization.DeletionConsumerContract{ID: consumer, Version: 1})
	}
	plan := organization.DeletionPlanSpec{Key: organization.DeletionPlanKey{TenantID: "tenant", OrganizationID: "organization", CascadeID: organization.CascadeID(id), Generation: 1}, OrganizationVersion: 4, ProfileVersion: 1, ArchivedAt: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), ConsumerManifestVersion: profile.ConsumerManifestVersion, Consumers: profile.Consumers}
	prepared := kernel.RequestKeyPreparationBinding{Namespace: "native-org", Scope: kernel.RequestKeyScope{TenantID: "tenant", ActorID: "owner", ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}, Admission: kernel.RequestKeyAdmission{CommandID: binding.CommandID, FingerprintKeyVersion: 1}, Feature: kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}, Operation: op}, PolicyVersion: 1, IntentDigest: [32]byte{1}}
	return crypto, prepared, deletionPlanRecord{Binding: binding, Plan: plan}, profile
}
