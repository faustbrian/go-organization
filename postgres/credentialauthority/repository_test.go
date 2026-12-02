package credentialauthority

import (
	"context"
	"errors"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
)

func TestUninitializedRepositoryReturnsNoAuthority(t *testing.T) {
	query := organization.CredentialAuthorityQuery{TenantID: "tenant", OrganizationID: "org"}
	for _, repository := range []*Repository{nil, {}} {
		for _, ctx := range []context.Context{nil, t.Context()} {
			observation, err := repository.ObserveCredentialAuthority(ctx, query)
			if !errors.Is(err, organization.ErrInvalidInput) || observation != (organization.CredentialAuthorityObservation{}) {
				t.Fatal("uninitialized reader returned authority", err)
			}
			if err := repository.RequireCredentialAuthority(ctx, kernel.Work{}, nil, organization.CredentialAuthorityObservation{}); !errors.Is(err, organization.ErrInvalidInput) {
				t.Fatal("uninitialized repository accepted Work", err)
			}
		}
	}
}

func TestNewRepositoryRejectsMissingPrimaryPool(t *testing.T) {
	for _, pool := range []*database.Pool{nil, {}} {
		if repository, err := NewRepository(pool, time.Second); repository != nil || !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("missing primary pool accepted", err)
		}
	}
}
