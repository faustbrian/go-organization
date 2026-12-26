//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// The deletion-pending fence admits only an archived organization with the
// cited cascade generation admitted and unclosed. It refuses an active
// organization, an archived one without an admitted deletion or with another
// generation, and one whose deletion closed, deleted or archived-held. A
// deleted organization never matches: deletion always leaves its closure.
// Without the organization credential epoch the fence is unavailable.
func TestDeletionPendingFenceAdmitsOnlyAnUnclosedArchivedDeletion(t *testing.T) {
	observe := func(t *testing.T, f *ownerFixture, tenant string, cascade organization.CascadeID, generation uint64) (organizationpg.DeletionPendingObservation, error) {
		t.Helper()
		repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		return repository.ObserveDeletionPending(f.ctx, organizationpg.DeletionPendingQuery{TenantID: identity.TenantID(tenant), OrganizationID: metadataOrganization, CascadeID: cascade, Generation: generation})
	}
	other, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}

	t.Run("active and archived without an admitted deletion", func(t *testing.T) {
		f := deletionAdmissionFixture(t)
		// Without the credential epoch the fence has nothing to cite.
		if _, err := observe(t, f, transferTenants["org-test-basic"], other, 1); !errors.Is(err, organization.ErrUnavailable) {
			t.Fatal("the fence ran without the organization credential epoch", err)
		}
		installCredentialAuthority(t, f.orgFixture)
		// The setup runs once the organization exists and before it is archived.
		d := archivedDeletionCaseWith(t, f, true, func(tenant string) {
			if _, err := observe(t, f, tenant, other, 1); !errors.Is(err, organization.ErrForbidden) {
				t.Fatal("an active organization was fenced as pending deletion", err)
			}
		}, organization.OrganizationHoldInitializeUnheld)
		if _, err := observe(t, f, d.tenant, other, 1); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("an archived organization without an admitted deletion was fenced as pending deletion", err)
		}
	})

	t.Run("pending, then deleted", func(t *testing.T) {
		f := deletionAdmissionFixture(t)
		installCredentialAuthority(t, f.orgFixture)
		d, cascade := admittedDeletion(t, f, nil)
		got, err := observe(t, f, d.tenant, cascade.CascadeID, cascade.Generation)
		if err != nil || got.Version == 0 || got.CredentialVersion < 2 || got.Query.CascadeID != cascade.CascadeID || !got.Unheld || got.HoldVersion == 0 {
			t.Fatal("the pending deletion was not fenced at its credential epoch", got, err)
		}
		if _, err := observe(t, f, d.tenant, other, cascade.Generation); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("another cascade was fenced as the pending deletion", err)
		}
		if _, err := observe(t, f, d.tenant, cascade.CascadeID, cascade.Generation+1); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("another generation was fenced as the pending deletion", err)
		}
		s := deletionClosureService(t, f, true)
		d.acknowledgeAll(t, s, cascade, "")
		if closed, err := d.close(t, s, cascade); err != nil || closed.Status != organization.CascadeDeleted {
			t.Fatal("close the deletion", closed.Status, err)
		}
		if _, err := observe(t, f, d.tenant, cascade.CascadeID, cascade.Generation); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("a deleted organization was fenced as pending deletion", err)
		}
	})

	t.Run("archived-held", func(t *testing.T) {
		f := deletionAdmissionFixture(t)
		installCredentialAuthority(t, f.orgFixture)
		d, cascade := admittedDeletion(t, f, nil)
		s := deletionClosureService(t, f, true)
		holds := organizationHoldNativeOwner(t, f, true)
		if _, err := holds.Change(f.ctx, organizationHoldRequest(t, f.auth(d.tenant, organizationHoldPrivacyAdmin), readOrganizationHold(t, f, holds).Record, organization.OrganizationHoldPlace, "pending-place"), "127.0.0.1"); err != nil {
			t.Fatal("place the hold", err)
		}
		// Held before it closes, the deletion is still pending, and the fence
		// reports the hold so an erasing caller skips its erasure.
		held, err := observe(t, f, d.tenant, cascade.CascadeID, cascade.Generation)
		if err != nil || held.Unheld || held.HoldVersion < 2 {
			t.Fatal("a held pending deletion did not report its hold", held, err)
		}
		if closed, err := d.close(t, s, cascade); err != nil || closed.Status != organization.CascadeArchivedHeld {
			t.Fatal("close the held deletion", closed.Status, err)
		}
		if _, err := observe(t, f, d.tenant, cascade.CascadeID, cascade.Generation); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("an archived-held organization was fenced as pending deletion", err)
		}
	})

	t.Run("caller cancellation", func(t *testing.T) {
		f := deletionAdmissionFixture(t)
		installCredentialAuthority(t, f.orgFixture)
		d, cascade := admittedDeletion(t, f, nil)
		repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		cancelled, cancel := context.WithCancel(f.ctx)
		cancel()
		if _, err := repository.ObserveDeletionPending(cancelled, organizationpg.DeletionPendingQuery{TenantID: identity.TenantID(d.tenant), OrganizationID: metadataOrganization, CascadeID: cascade.CascadeID, Generation: cascade.Generation}); !errors.Is(err, context.Canceled) {
			t.Fatal("a cancelled observation was not the caller's cause", err)
		}
	})
}
