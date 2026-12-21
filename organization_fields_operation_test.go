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

func TestOrganizationFieldsOperationRequestsKeepCustodyAndTypedSyntax(t *testing.T) {
	key, err := identity.NewIdempotencyKey([]byte("typed-original-key"))
	if err != nil {
		t.Fatal(err)
	}
	auth := organization.Authentication{TenantID: "tenant", Bearer: authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")}
	fields := []identity.AttributeUpdate{{Name: "private-field-marker", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool}}}}
	create := organization.OrganizationFieldsCreateOperationRequest{CreateOperationRequest: organization.CreateOperationRequest{Authentication: auth, IdempotencyKey: key, Name: "Example", Slug: "example", CorrelationID: "original"}, SchemaVersion: 1, Fields: fields}
	update := organization.OrganizationFieldsUpdateOperationRequest{UpdateOperationRequest: organization.UpdateOperationRequest{Authentication: auth, IdempotencyKey: key, OrganizationID: "org", OrganizationVersion: 1, Name: "Example", Slug: "example", CorrelationID: "original"}, SchemaVersion: 1, Fields: fields}
	for _, r := range []interface{ Validate() error }{create, update} {
		if err := r.Validate(); err != nil {
			t.Fatal("typed false value rejected", err)
		}
		if _, err := json.Marshal(r); !errors.Is(err, organization.ErrSensitiveSerialization) {
			t.Fatal("typed custody serialized", err)
		}
		if got := fmt.Sprintf("%#v", r); !strings.Contains(got, "redacted") || strings.Contains(got, "private-field-marker") {
			t.Fatal("typed diagnostics exposed values")
		}
	}
	create.SchemaVersion = 0
	update.Fields = append(update.Fields, fields...)
	if !errors.Is(create.Validate(), organization.ErrInvalidInput) || !errors.Is(update.Validate(), organization.ErrInvalidInput) {
		t.Fatal("missing schema or duplicate fields accepted")
	}
	create.SchemaVersion = 1
	create.IdempotencyKey = identity.IdempotencyKey{}
	update.Fields = fields
	update.OrganizationVersion = 0
	if !errors.Is(create.Validate(), organization.ErrInvalidInput) || !errors.Is(update.Validate(), organization.ErrInvalidInput) {
		t.Fatal("typed request lost original custody requirements")
	}
}

func TestOrganizationFieldsOperationRecoveryRetainsSelectedSchema(t *testing.T) {
	for _, op := range []organization.Operation{organization.Create, organization.Update} {
		r := organization.OperationRecoveryRequest{
			Authentication: organization.Authentication{TenantID: "tenant", Bearer: authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")},
			Binding:        identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "owner", ActorID: "owner", ActorKind: authorization.SubjectUser, OperationID: string(op), RecordID: "org", PolicyID: "organization", PolicyVersion: 1, SchemaID: "organization-fields", SchemaVersion: 1, CorrelationID: "original"},
		}
		if err := r.Validate(); err != nil {
			t.Fatalf("selected %s original recovery rejected: %v", op, err)
		}
		r.Binding.OperationID = string(organization.AddMember)
		if !errors.Is(r.Validate(), organization.ErrInvalidInput) {
			t.Fatal("typed schema admitted for an unrelated operation")
		}
	}
}
