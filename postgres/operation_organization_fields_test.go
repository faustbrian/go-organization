package postgres_test

import (
	"context"
	"errors"
	"testing"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type organizationFieldOperations interface {
	CreateFields(context.Context, organization.OrganizationFieldsCreateOperationRequest, string) (organization.StoreResult, error)
	UpdateFields(context.Context, organization.OrganizationFieldsUpdateOperationRequest, string) (organization.StoreResult, error)
	GetOrganizationFields(context.Context, organization.ReadRequest) (organization.OrganizationFieldsView, error)
}

func TestOrganizationFieldsOperationCapability(t *testing.T) {
	for _, candidate := range []*organizationpg.OperationService{nil, {}} {
		service, ok := any(candidate).(organizationFieldOperations)
		if !ok {
			t.Fatal("typed original-key operation capability is missing")
		}
		for _, ctx := range []context.Context{nil, t.Context()} {
			if result, err := service.CreateFields(ctx, organization.OrganizationFieldsCreateOperationRequest{}, "127.0.0.1"); !errors.Is(err, organization.ErrInvalidInput) || result != (organization.StoreResult{}) {
				t.Fatal("missing typed create owner accepted", err)
			}
			if result, err := service.UpdateFields(ctx, organization.OrganizationFieldsUpdateOperationRequest{}, "127.0.0.1"); !errors.Is(err, organization.ErrInvalidInput) || result != (organization.StoreResult{}) {
				t.Fatal("missing typed update owner accepted", err)
			}
			if result, err := service.GetOrganizationFields(ctx, organization.ReadRequest{}); !errors.Is(err, organization.ErrInvalidInput) || result.Organization.ID != "" || len(result.Fields) != 0 {
				t.Fatal("missing typed read owner accepted", err)
			}
		}
	}
}
