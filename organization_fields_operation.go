package organization

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
)

// OrganizationFieldsCreateOperationRequest selects typed fields on the original
// keyed create. The existing durable owner allocates both IDs only on admission;
// matching retries recover the original outcome, and changed field intent
// conflicts. Fields are bounded declared replacements, not prepared authority.
type OrganizationFieldsCreateOperationRequest struct {
	CreateOperationRequest
	SchemaVersion uint32
	Fields        []identity.AttributeUpdate
}

// OrganizationFieldsUpdateOperationRequest selects typed replacements on the
// original exact-version keyed update. Omitted fields survive; replay retains
// the original command, version and outcome without preparing new authority.
type OrganizationFieldsUpdateOperationRequest struct {
	UpdateOperationRequest
	SchemaVersion uint32
	Fields        []identity.AttributeUpdate
}

// Validate checks syntax and custody only, not the selected native schema,
// authorization, key admission, normalization or command outcome.
func (r OrganizationFieldsCreateOperationRequest) Validate() error {
	if r.CreateOperationRequest.Validate() != nil || r.SchemaVersion == 0 {
		return ErrInvalidInput
	}
	_, err := organizationFieldScalars(r.Fields)
	return err
}

// Validate checks bounded replacement syntax and original exact-version custody
// without authenticating, admitting a key or refreshing the original command.
func (r OrganizationFieldsUpdateOperationRequest) Validate() error {
	if r.UpdateOperationRequest.Validate() != nil || r.SchemaVersion == 0 {
		return ErrInvalidInput
	}
	_, err := organizationFieldScalars(r.Fields)
	return err
}

// Format redacts typed values and original request custody.
func (OrganizationFieldsCreateOperationRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.OrganizationFieldsCreateOperationRequest(redacted)"))
}

// Format redacts typed values and original request custody.
func (OrganizationFieldsUpdateOperationRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.OrganizationFieldsUpdateOperationRequest(redacted)"))
}

// operationRecoveryDescriptor permits only the explicitly selected typed create
// and update framing. All other operations keep their original schema check.
func operationRecoveryDescriptor(b identity.CommandBinding) identity.FeatureOperation {
	op := Operation(b.OperationID)
	descriptor := op.Descriptor()
	if b.SchemaID == "organization-fields" && (op == Create || op == Update) {
		descriptor.SchemaID = "organization-fields"
	}
	if b.SchemaID == "organization-team-fields" && (op == CreateTeam || op == UpdateTeam) {
		descriptor.SchemaID = "organization-team-fields"
	}
	if b.SchemaID == MemberRolesCommandSchema && op == UpdateMember {
		descriptor.SchemaID = MemberRolesCommandSchema
	}
	return descriptor
}
