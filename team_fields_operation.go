package organization

import (
	"fmt"

	identity "github.com/faustbrian/go-identity"
)

// TeamFieldsCreateOperationRequest selects declared metadata on the existing
// original-key team create owner. It adds neither caller command nor authority.
type TeamFieldsCreateOperationRequest struct {
	CreateTeamOperationRequest
	SchemaVersion uint32
	Fields        []identity.AttributeUpdate
}

// TeamFieldsUpdateOperationRequest retains exact parent/team epochs and the
// original key. Omitted values survive and changed intent must conflict.
type TeamFieldsUpdateOperationRequest struct {
	UpdateTeamOperationRequest
	SchemaVersion uint32
	Fields        []identity.AttributeUpdate
}

// Validate checks bounded syntax, not native schema, authority or key admission.
func (r TeamFieldsCreateOperationRequest) Validate() error {
	if r.CreateTeamOperationRequest.Validate() != nil || r.SchemaVersion == 0 {
		return ErrInvalidInput
	}
	_, err := organizationFieldScalars(r.Fields)
	return err
}

// Validate checks bounded syntax without authenticating or renewing commands.
func (r TeamFieldsUpdateOperationRequest) Validate() error {
	if r.UpdateTeamOperationRequest.Validate() != nil || r.SchemaVersion == 0 {
		return ErrInvalidInput
	}
	_, err := organizationFieldScalars(r.Fields)
	return err
}

// Format redacts typed values, original key and borrowed authentication.
func (TeamFieldsCreateOperationRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.TeamFieldsCreateOperationRequest(redacted)"))
}

// Format redacts typed values, original key and borrowed authentication.
func (TeamFieldsUpdateOperationRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.TeamFieldsUpdateOperationRequest(redacted)"))
}
