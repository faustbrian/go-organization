package organization_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func TestTeamFieldsOperationRequestsRetainOriginalCustodyAndSchema(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("typed-team-key"))
	if err != nil {
		t.Fatal(err)
	}
	auth := organization.Authentication{TenantID: "tenant", Bearer: authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")}
	fields := []identity.AttributeUpdate{{Name: "private-team-marker", Value: orgString("Ordinary metadata")}}
	create := organization.TeamFieldsCreateOperationRequest{CreateTeamOperationRequest: organization.CreateTeamOperationRequest{Authentication: auth, IdempotencyKey: key, OrganizationID: "org", TeamID: "team", OrganizationVersion: 1, Name: "Example", CorrelationID: "original"}, SchemaVersion: 1, Fields: fields}
	update := organization.TeamFieldsUpdateOperationRequest{UpdateTeamOperationRequest: organization.UpdateTeamOperationRequest{Authentication: auth, IdempotencyKey: key, OrganizationID: "org", TeamID: "team", OrganizationVersion: 1, TeamVersion: 1, Name: "Example", CorrelationID: "original"}, SchemaVersion: 1, Fields: fields}
	for _, request := range []interface{ Validate() error }{create, update} {
		if err := request.Validate(); err != nil {
			t.Fatal("valid original-key typed request rejected", err)
		}
		if _, err := json.Marshal(request); !errors.Is(err, organization.ErrSensitiveSerialization) {
			t.Fatal("typed original custody serialized", err)
		}
		if got := fmt.Sprintf("%#v", request); !strings.Contains(got, "redacted") || strings.Contains(got, "private-team-marker") {
			t.Fatal("diagnostics exposed metadata/custody")
		}
	}
	create.SchemaVersion = 0
	update.TeamVersion = 0
	if !errors.Is(create.Validate(), organization.ErrInvalidInput) || !errors.Is(update.Validate(), organization.ErrInvalidInput) {
		t.Fatal("missing schema or team version admitted")
	}
	create.SchemaVersion = 1
	create.IdempotencyKey = identity.IdempotencyKey{}
	update.TeamVersion = 1
	update.Fields = append(update.Fields, fields...)
	if !errors.Is(create.Validate(), organization.ErrInvalidInput) || !errors.Is(update.Validate(), organization.ErrInvalidInput) {
		t.Fatal("missing key or duplicate field admitted")
	}
	for _, op := range []organization.Operation{organization.CreateTeam, organization.UpdateTeam} {
		recovery := organization.OperationRecoveryRequest{Authentication: auth, Binding: identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "owner", ActorID: "owner", ActorKind: authorization.SubjectUser, OperationID: string(op), RecordID: "org", PolicyID: "organization", PolicyVersion: 1, SchemaID: "organization-team-fields", SchemaVersion: 1, CorrelationID: "original"}}
		if err := recovery.Validate(); err != nil {
			t.Fatal("selected original team recovery rejected", err)
		}
		recovery.Binding.OperationID = string(organization.DeleteTeam)
		if !errors.Is(recovery.Validate(), organization.ErrInvalidInput) {
			t.Fatal("typed team schema widened to deletion")
		}
	}
}
