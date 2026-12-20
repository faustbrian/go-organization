package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type teamListOperation interface {
	ListTeams(context.Context, organization.TeamReadRequest) (organization.View, error)
}

func TestListTeamsOperationRequiresNativeOwner(t *testing.T) {
	var absent *organizationpg.OperationService
	for _, source := range []*organizationpg.OperationService{absent, {}} {
		reader, ok := any(source).(teamListOperation)
		if !ok {
			t.Fatal("native operation team list is missing")
		}
		view, err := reader.ListTeams(t.Context(), organization.TeamReadRequest{})
		if !errors.Is(err, organization.ErrInvalidInput) || !reflect.DeepEqual(view, organization.View{}) {
			t.Fatal("unconfigured operation exposed team metadata", err)
		}
	}
}
