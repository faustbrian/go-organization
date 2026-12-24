package organization

import "testing"

func TestRetainDeletionPlanHasItsOwnOperation(t *testing.T) {
	plan, deletion := RetainDeletionPlan.Descriptor(), Delete.Descriptor()
	if plan.OperationID != string(RetainDeletionPlan) || plan.SchemaID != "organization-deletion-plan" || plan.Owner != "organization" || plan.RecordRequirement != deletion.RecordRequirement || plan.OperationID == deletion.OperationID || plan.SchemaID == deletion.SchemaID {
		t.Fatal("the deletion plan does not have its own operation", plan)
	}
}
