package postgres

import (
	"context"
	"errors"
	"testing"

	organization "github.com/faustbrian/go-organization"
)

func TestDeletionPendingRefusesInvalidQueries(t *testing.T) {
	cascade, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	valid := DeletionPendingQuery{TenantID: "tenant-a", OrganizationID: "organization-a", CascadeID: cascade, Generation: 1}
	r := &Repository{}
	for name, q := range map[string]DeletionPendingQuery{
		"tenant":       {OrganizationID: valid.OrganizationID, CascadeID: cascade, Generation: 1},
		"organization": {TenantID: valid.TenantID, CascadeID: cascade, Generation: 1},
		"cascade":      {TenantID: valid.TenantID, OrganizationID: valid.OrganizationID, CascadeID: "not-a-cascade", Generation: 1},
		"generation":   {TenantID: valid.TenantID, OrganizationID: valid.OrganizationID, CascadeID: cascade},
	} {
		if _, err := r.ObserveDeletionPending(context.Background(), q); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("an invalid deletion query was accepted", name, err)
		}
	}
	if _, err := (*Repository)(nil).ObserveDeletionPending(context.Background(), valid); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("a nil repository was accepted", err)
	}
}
