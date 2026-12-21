package postgres

import (
	"encoding/json"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func TestOrganizationFieldsOperationOriginalBindingFraming(t *testing.T) {
	for _, op := range []organization.Operation{organization.Create, organization.Update} {
		p, admission, original := operationCodecFixture(t)
		p.op, p.organizationFields = op, true
		admission.Scope.RouteID = string(op)
		admission.Feature = p.feature()
		original.OperationID, original.SchemaID = string(op), "organization-fields"
		plain, err := json.Marshal(operationStoredBinding(original))
		if err != nil {
			t.Fatal(err)
		}
		wire := sealOperationFixture(t, p, admission, plain)
		if got, err := p.restoreInput(t.Context(), admission, wire); err != nil || got != original {
			t.Fatal("selected original command framing was not retained", err)
		}
		p.organizationFields = false
		if got, err := p.restoreInput(t.Context(), admission, wire); err == nil || got != (identity.CommandBinding{}) {
			t.Fatal("typed original binding reinterpreted under legacy framing")
		}
	}
}
