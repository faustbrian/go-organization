package postgres

import (
	"errors"
	"slices"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func deletionOperationCommand(t *testing.T, op organization.Operation) identity.Command {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	descriptor := op.Descriptor()
	binding := identity.CommandBinding{CommandID: id, TenantID: "tenant", UserID: "owner", ActorID: "owner", ActorKind: authorization.SubjectUser, RecordID: "org", OperationID: descriptor.OperationID, SchemaID: descriptor.SchemaID, SchemaVersion: descriptor.SchemaVersion, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "original"}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: descriptor})
	if err != nil {
		t.Fatal(err)
	}
	return command
}

// Synthetic framing tests only the decode guard: a plan never executes, and a
// plan-only participant never admits a deletion.
func TestDeletionPlanCommandsNeverDecodeAndPlanOnlyParticipantsRefuseDelete(t *testing.T) {
	plan := &Contributor{repository: new(Repository), config: ContributorConfig{PolicyID: "policy", PolicyVersion: 1}, deletionPlanCustody: true}
	ops := plan.FeatureOperations()
	if !slices.Contains(ops, organization.RetainDeletionPlan.Descriptor()) || slices.Contains(ops, organization.Delete.Descriptor()) {
		t.Fatal("a plan-only participant registered the wrong deletion operations")
	}
	for _, op := range []organization.Operation{organization.RetainDeletionPlan, organization.Delete} {
		if _, err := plan.decode(deletionOperationCommand(t, op)); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("a plan-only participant decoded a deletion command", op, err)
		}
	}
	ordinary := &Contributor{repository: new(Repository), config: ContributorConfig{PolicyID: "policy", PolicyVersion: 1}}
	for _, op := range ordinary.FeatureOperations() {
		if op == organization.RetainDeletionPlan.Descriptor() || op == organization.Delete.Descriptor() {
			t.Fatal("an ordinary participant registered a deletion operation", op)
		}
	}
	if _, err := ordinary.decode(deletionOperationCommand(t, organization.RetainDeletionPlan)); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("a plan command decoded", err)
	}
}
