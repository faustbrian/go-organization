package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Only code-free plan metadata belongs in the original request-key ciphertext.
// Session bearers, signed proof records and initiating keys are never serialized.
type deletionPlanRecord struct {
	Binding identity.CommandBinding
	Plan    organization.DeletionPlanSpec
}

type deletionPlanProjection struct {
	Binding identity.CommandBinding
	Plan    organization.DeletionPlan
}

func deletionPlanContext(configuration string, b kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	expected := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}, Operation: organization.RetainDeletionPlan.Descriptor()}
	if !scope(configuration) || !scope(b.Namespace) || b.Feature != expected || b.Scope.Method != "POST" || b.Scope.RouteID != string(organization.RetainDeletionPlan) || b.Scope.ActorKind != authorization.SubjectUser || !scope(string(b.Scope.TenantID)) || !scope(string(b.Scope.ActorID)) || b.Admission.CommandID == "" || b.Admission.FingerprintKeyVersion == 0 || b.PolicyVersion == 0 || b.IntentDigest == ([32]byte{}) {
		return envelope.Context{}, organization.ErrInvalidInput
	}
	wire, err := json.Marshal(struct {
		Configuration string
		Namespace     string
		Scope         kernel.RequestKeyScope
		Admission     kernel.RequestKeyAdmission
		Feature       kernel.FeatureRegistration
		Policy        uint64
		Intent        [32]byte
	}{configuration, b.Namespace, b.Scope, b.Admission, b.Feature, b.PolicyVersion, b.IntentDigest})
	if err != nil {
		return envelope.Context{}, organization.ErrInvalidInput
	}
	digest := sha256.Sum256(wire)
	return envelope.NewContext(map[string]string{"profile": "organization-deletion-plan-input-v1", "binding": hex.EncodeToString(digest[:])})
}

func validateDeletionPlanRecord(b kernel.RequestKeyPreparationBinding, r deletionPlanRecord, key organization.DeletionPlanKey, version uint64, profile organization.DeletionPreparationConfig) (deletionPlanProjection, error) {
	if r.Binding.ValidateFor(organization.RetainDeletionPlan.Descriptor()) != nil || r.Binding.CommandID != b.Admission.CommandID || r.Binding.TenantID != b.Scope.TenantID || r.Binding.ActorID != b.Scope.ActorID || r.Binding.ActorKind != b.Scope.ActorKind || r.Binding.UserID != identity.UserID(b.Scope.ActorID) || r.Binding.PolicyVersion != b.PolicyVersion || r.Binding.RecordID != string(r.Plan.Key.OrganizationID) || r.Binding.TenantID != r.Plan.Key.TenantID {
		return deletionPlanProjection{}, organization.ErrUnavailable
	}
	plan, err := organization.NewDeletionPlan(r.Plan)
	if err != nil {
		return deletionPlanProjection{}, organization.ErrUnavailable
	}
	if key.Validate() != nil || r.Plan.Key != key || version == 0 || r.Plan.OrganizationVersion != version || r.Plan.ProfileVersion != profile.Version || r.Plan.ConsumerManifestVersion != profile.ConsumerManifestVersion {
		return deletionPlanProjection{}, organization.ErrConflict
	}
	expected := r.Plan
	expected.Consumers = profile.Consumers
	selected, err := organization.NewDeletionPlan(expected)
	if err != nil || selected.Digest() != plan.Digest() {
		return deletionPlanProjection{}, organization.ErrConflict
	}
	// The manifest names the organization owner and only catalog consumers;
	// which of them are installed is the composition's decision.
	if !slices.ContainsFunc(profile.Consumers, func(c organization.DeletionConsumerContract) bool { return c.ID == "organization" }) {
		return deletionPlanProjection{}, organization.ErrInvalidInput
	}
	for _, c := range profile.Consumers {
		if !slices.Contains(organization.OrganizationDeletionConsumers(), c.ID) {
			return deletionPlanProjection{}, organization.ErrInvalidInput
		}
	}
	return deletionPlanProjection{Binding: r.Binding, Plan: plan}, nil
}

func sealDeletionPlan(ctx context.Context, crypto *envelope.Service, active, configuration string, b kernel.RequestKeyPreparationBinding, r deletionPlanRecord, profile organization.DeletionPreparationConfig) ([]byte, error) {
	if ctx == nil || crypto == nil {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := validateDeletionPlanRecord(b, r, r.Plan.Key, r.Plan.OrganizationVersion, profile); err != nil {
		return nil, err
	}
	aad, err := deletionPlanContext(configuration, b)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(r)
	defer clear(plain)
	if err != nil || len(plain) > 65536 {
		return nil, organization.ErrInvalidInput
	}
	sealed, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: active, Context: aad})
	if err != nil {
		return nil, operationError(ctx, err)
	}
	return sealed.MarshalBinary()
}

func openDeletionPlan(ctx context.Context, crypto *envelope.Service, configuration string, b kernel.RequestKeyPreparationBinding, wire []byte, key organization.DeletionPlanKey, version uint64, profile organization.DeletionPreparationConfig) (deletionPlanProjection, error) {
	if ctx == nil || crypto == nil {
		return deletionPlanProjection{}, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return deletionPlanProjection{}, err
	}
	if len(wire) == 0 || len(wire) > 98304 {
		return deletionPlanProjection{}, organization.ErrUnavailable
	}
	aad, err := deletionPlanContext(configuration, b)
	if err != nil {
		return deletionPlanProjection{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return deletionPlanProjection{}, organization.ErrUnavailable
	}
	plain, err := crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) > 65536 {
		return deletionPlanProjection{}, operationError(ctx, organization.ErrUnavailable)
	}
	var record deletionPlanRecord
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&record) != nil {
		return deletionPlanProjection{}, organization.ErrUnavailable
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return deletionPlanProjection{}, organization.ErrUnavailable
	}
	return validateDeletionPlanRecord(b, record, key, version, profile)
}
