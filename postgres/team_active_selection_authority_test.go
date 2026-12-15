package postgres_test

import (
	"errors"
	"testing"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestReadActiveTeamSelectionRejectsUninitializedRepository(t *testing.T) {
	for _, repository := range []*organizationpg.Repository{nil, {}} {
		got, err := repository.ReadActiveTeamSelection(t.Context(), "tenant", "user", "", "team")
		if !errors.Is(err, organization.ErrInvalidInput) || got != (organizationpg.ActiveTeamSelection{}) {
			t.Fatal("uninitialized repository supplied membership", got, err)
		}
	}
}
