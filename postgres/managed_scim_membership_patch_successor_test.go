package postgres_test

import (
	"context"
	"errors"
	"math"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestManagedSCIMMembershipPatchSuccessorMigrationInput(t *testing.T) {
	for _, version := range []uint64{0, math.MaxUint64} {
		if _, err := (organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: version}).Load(context.Background()); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("invalid PATCH expansion version accepted", err)
		}
	}
	source := organizationpg.ManagedSCIMMembershipPatchSuccessorMigrationSource{Version: 311}
	if _, err := source.Load(nil); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil PATCH expansion context accepted", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("PATCH expansion lost cancellation", err)
	}
	steps, err := source.Load(context.Background())
	if err != nil || len(steps) != 1 || steps[0].Version() != 311 || steps[0].TransactionMode() != migrations.TransactionModeDefault || steps[0].DownSQL() != "" {
		t.Fatal("PATCH expansion is not one forward transactional step", err)
	}
}

func TestManagedSCIMDirectoryCommittedPatchChildRequiresExactAdvancingProfile(t *testing.T) {
	source := organizationpg.DirectoryMembershipSource{TenantID: "tenant", OrganizationID: "organization", UserID: "user", ProviderID: "provider", ConnectionID: "connection", ResourceID: "resource"}
	operation := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.user-patch", SchemaID: "identity.scim.user-patch.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
	receipt := identity.CommandResult{
		Binding: identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: source.TenantID, UserID: source.UserID, ActorID: "directory-service", ActorKind: authorization.SubjectServiceAccount, OperationID: operation.OperationID, PolicyID: "directory", PolicyVersion: 1, SchemaID: operation.SchemaID, SchemaVersion: 1, CorrelationID: "parent", RecordID: string(source.ResourceID)},
		Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-event",
		Feature: &identity.FeatureReceipt{Operation: operation, BeforeVersion: 31, AfterVersion: 32},
	}
	if err := receipt.Validate(); err != nil {
		t.Fatal("invalid exact PATCH receipt fixture", err)
	}
	if _, err := organizationpg.NewManagedSCIMDirectoryCommittedPatchChild(source, receipt); err != nil {
		t.Fatal("exact advancing PATCH profile rejected", err)
	}
	for _, scenario := range []string{"unchanged", "overflow", "zero-before", "replace", "delete", "wrong-schema", "wrong-version-policy", "not-committed", "missing-feature"} {
		t.Run(scenario, func(t *testing.T) {
			candidate := receipt
			feature := *receipt.Feature
			candidate.Feature = &feature
			switch scenario {
			case "unchanged":
				feature.AfterVersion = feature.BeforeVersion
				if candidate.Validate() != nil {
					t.Fatal("unchanged native PATCH fixture is not structurally valid")
				}
			case "overflow":
				feature.BeforeVersion, feature.AfterVersion = math.MaxUint64, 0
			case "zero-before":
				feature.BeforeVersion, feature.AfterVersion = 0, 1
			case "replace":
				feature.Operation = identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.user-replace", SchemaID: "identity.scim.user-replace.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
			case "delete":
				feature.Operation = identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.user-delete", SchemaID: "identity.scim.user-delete.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser}
			case "wrong-schema":
				feature.Operation.SchemaID = "identity.scim.user-patch.other-v1"
			case "wrong-version-policy":
				feature.Operation.VersionPolicy = identity.FeatureVersionSequential
			case "not-committed":
				candidate.Outcome = identity.CommitOutcomeUnknown
			case "missing-feature":
				candidate.Feature = nil
			}
			candidate.Binding.OperationID, candidate.Binding.SchemaID = feature.Operation.OperationID, feature.Operation.SchemaID
			if child, err := organizationpg.NewManagedSCIMDirectoryCommittedPatchChild(source, candidate); !errors.Is(err, organization.ErrForbidden) || child != (organizationpg.DirectorySourceCommittedChild{}) {
				t.Fatal("non-advancing or mismatched PATCH profile accepted", err)
			}
		})
	}
}
