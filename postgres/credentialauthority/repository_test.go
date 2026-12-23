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

func TestCredentialEpochRejectsInvalidInputWithoutIO(t *testing.T) {
	var unset *Repository
	if e, err := unset.ObserveCredentialEpoch(context.Background(), "tenant", "org"); !errors.Is(err, organization.ErrInvalidInput) || e != (CredentialEpoch{}) {
		t.Fatal("uninitialized repository observed an epoch", err)
	}
	if err := unset.RequireCredentialEpoch(context.Background(), kernel.Work{}, nil, CredentialEpoch{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("uninitialized repository fenced an epoch", err)
	}
	for _, e := range []CredentialEpoch{
		{},
		{TenantID: "tenant", OrganizationID: "org", State: organization.LifecycleArchived, Version: 0, CredentialVersion: 2},
		{TenantID: "tenant", OrganizationID: "org", State: organization.LifecycleArchived, Version: 3, CredentialVersion: 0},
		{TenantID: "tenant", OrganizationID: "org", State: "frozen", Version: 3, CredentialVersion: 2},
	} {
		if e.valid() {
			t.Fatal("invalid credential epoch accepted", e)
		}
	}
	retired := CredentialEpoch{TenantID: "tenant", OrganizationID: "org", State: "deleted", Version: 3, CredentialVersion: 3}
	if !retired.valid() || !retired.Retired() {
		t.Fatal("deleted organization epoch rejected")
	}
	if (CredentialEpoch{State: organization.LifecycleActive}).Retired() {
		t.Fatal("active organization reported retired")
	}
}
