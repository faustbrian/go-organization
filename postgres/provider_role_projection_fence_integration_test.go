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
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestAdvanceProviderRoleProjectionPostgres(t *testing.T) {
	f := newOrgFixture(t, organizationpg.DynamicRoleMigrationSource{Version: 305},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 306},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 307},
		organizationpg.CredentialAuthorityMigrationSource{Version: 308})
	const tenant identity.TenantID = "org-test-basic"
	f.create(t, string(tenant))
	f.create(t, "org-test-scope")
	keys, err := keyring.New(map[string][]byte{"projection-fence": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	store := &providerRoleProjectionFenceStore{}
	repo, err := organizationpg.NewRepositoryWithProviderRoleProjection(f.pool, organizationpg.Config{MaximumDuration: time.Second}, organizationpg.ProviderRoleProjectionConfig{
		TenantID: tenant, OrganizationID: metadataOrganization, Store: store, Envelope: crypto, KeyReference: "projection-fence",
	})
	if err != nil {
		t.Fatal(err)
	}
	q := organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization}
	zero := organization.CredentialAuthorityObservation{}
	advance := func(ctx context.Context) (organization.CredentialAuthorityObservation, error) {
		t.Helper()
		return repo.AdvanceProviderRoleProjection(ctx, tenant, metadataOrganization)
	}
	assertFailure := func(o organization.CredentialAuthorityObservation, err error) {
		t.Helper()
		if err == nil || o != zero {
			t.Fatalf("failed projection advance disclosed authority: %+v, %v", o, err)
		}
	}

	t.Run("exact_selected_store_and_uncached_owner_epoch", func(t *testing.T) {
		// No actual member is needed: this is active organization ownership,
		// not creator or permission authority.
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET state='removed' WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(metadataOrganization)); err != nil {
			t.Fatal(err)
		}
		var entered time.Time
		store.advance = func(ctx context.Context, epoch uint64) (uint64, error) {
			entered = time.Now()
			deadline, ok := ctx.Deadline()
			if !ok || deadline.After(entered.Add(50*time.Millisecond)) {
				t.Error("selected store did not receive the existing bounded projection budget")
			}
			return epoch, nil
		}
		o, err := advance(f.ctx)
		if err != nil || o.Validate(q, time.Now()) != nil || o.Version != 1 || o.CredentialVersion != 1 || o.Actor != (organization.Member{}) {
			t.Fatalf("active owner-only authority: %+v, %v", o, err)
		}
		if len(store.epochs) != 1 || store.epochs[0] != o.Version || store.reads != 0 || store.writes != 0 {
			t.Fatalf("advance did not use only the selected store and exact owner epoch: %+v", store)
		}
		if o.VerifiedAt.After(entered) || o.ReadStartedAt.After(o.VerifiedAt) || !o.ValidUntil.Equal(o.ReadStartedAt.Add(20*time.Second)) {
			t.Fatal("cache completion renewed the original authority observation")
		}
		current, err := repo.ObserveCredentialAuthority(f.ctx, q)
		if err != nil || current.Version != o.Version || current.CredentialVersion != o.CredentialVersion {
			t.Fatal("advancing the projection mutated PostgreSQL authority", err)
		}
	})

	t.Run("scope_invalid_and_unconfigured_never_touch_store", func(t *testing.T) {
		before := len(store.epochs)
		for _, scope := range []organization.CredentialAuthorityQuery{
			{TenantID: "org-test-scope", OrganizationID: metadataOrganization},
			{TenantID: tenant, OrganizationID: "other"},
			{TenantID: tenant},
			{OrganizationID: metadataOrganization},
		} {
			o, err := repo.AdvanceProviderRoleProjection(f.ctx, scope.TenantID, scope.OrganizationID)
			assertFailure(o, err)
		}
		o, err := advance(nil)
		assertFailure(o, err)
		var absent *organizationpg.Repository
		o, err = absent.AdvanceProviderRoleProjection(f.ctx, tenant, metadataOrganization)
		assertFailure(o, err)
		plain, err := organizationpg.NewRepositoryWithProviderRoleGrants(f.pool, organizationpg.Config{MaximumDuration: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		o, err = plain.AdvanceProviderRoleProjection(f.ctx, tenant, metadataOrganization)
		assertFailure(o, err)
		if len(store.epochs) != before {
			t.Fatal("denied or unconfigured scope touched the projection store")
		}
	})

	t.Run("inactive_owner_and_unhealthy_epoch_guard_never_touch_store", func(t *testing.T) {
		before := len(store.epochs)
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='archived',version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(metadataOrganization)); err != nil {
			t.Fatal(err)
		}
		o, err := advance(f.ctx)
		assertFailure(o, err)
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='active',version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(metadataOrganization)); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE organization.provider_role_sources DISABLE TRIGGER organization_provider_role_source_policy`); err != nil {
			t.Fatal(err)
		}
		o, err = advance(f.ctx)
		assertFailure(o, err)
		if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE organization.provider_role_sources ENABLE TRIGGER organization_provider_role_source_policy`); err != nil {
			t.Fatal(err)
		}
		if len(store.epochs) != before {
			t.Fatal("inactive authority or disabled epoch maintenance touched the store")
		}
	})

	t.Run("insufficient_or_failed_confirmation_returns_zero_even_after_advance", func(t *testing.T) {
		storeFailure := errors.New("projection acknowledgement unavailable")
		for _, tc := range []struct {
			name  string
			floor func(uint64) uint64
			err   error
		}{
			{"insufficient_floor", func(epoch uint64) uint64 { return epoch - 1 }, nil},
			{"advanced_but_failed", func(epoch uint64) uint64 { return epoch + 1 }, storeFailure},
		} {
			t.Run(tc.name, func(t *testing.T) {
				before := len(store.epochs)
				store.advance = func(_ context.Context, epoch uint64) (uint64, error) { return tc.floor(epoch), tc.err }
				o, err := advance(f.ctx)
				assertFailure(o, err)
				if len(store.epochs) != before+1 {
					t.Fatal("failed confirmation retried or bypassed the selected store")
				}
			})
		}
	})

	t.Run("original_authority_is_not_refreshed_by_a_newer_floor_or_retry", func(t *testing.T) {
		original, err := repo.ObserveCredentialAuthority(f.ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		before := len(store.epochs)
		var entered time.Time
		store.advance = func(_ context.Context, epoch uint64) (uint64, error) {
			entered = time.Now()
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(metadataOrganization)); err != nil {
				t.Fatal(err)
			}
			return epoch + 1, nil
		}
		o, err := advance(f.ctx)
		if err != nil || o.Version != original.Version || o.CredentialVersion != original.CredentialVersion || o.Validate(q, time.Now()) != nil {
			t.Fatalf("newer floor replaced original PostgreSQL authority: %+v, %v", o, err)
		}
		if len(store.epochs) != before+1 || store.epochs[before] != original.Version || o.VerifiedAt.After(entered) || !o.ValidUntil.Equal(o.ReadStartedAt.Add(20*time.Second)) {
			t.Fatal("advance retried or renewed the original observation")
		}
		if o.Validate(q, o.ValidUntil) == nil {
			t.Fatal("returned observation survived its original freshness boundary")
		}
	})

	t.Run("cancellation_and_expired_budget_never_return_authority", func(t *testing.T) {
		before := len(store.epochs)
		cancelled, cancel := context.WithCancel(f.ctx)
		cancel()
		o, err := advance(cancelled)
		assertFailure(o, err)
		if len(store.epochs) != before {
			t.Fatal("already canceled operation touched the selected store")
		}
		store.advance = func(ctx context.Context, epoch uint64) (uint64, error) {
			<-ctx.Done()
			return epoch, nil
		}
		o, err = advance(f.ctx)
		assertFailure(o, err)
		ctx, stop := context.WithCancel(f.ctx)
		defer stop()
		store.advance = func(_ context.Context, epoch uint64) (uint64, error) {
			stop()
			return epoch, nil
		}
		o, err = advance(ctx)
		assertFailure(o, err)
	})
}

// Only Advance is meaningful at this external transport boundary. Read/Write
// counters reject accidentally treating a cached role snapshot as authority.
type providerRoleProjectionFenceStore struct {
	advance func(context.Context, uint64) (uint64, error)
	epochs  []uint64
	reads   int
	writes  int
}

func (s *providerRoleProjectionFenceStore) Advance(ctx context.Context, epoch uint64) (uint64, error) {
	s.epochs = append(s.epochs, epoch)
	return s.advance(ctx, epoch)
}

func (s *providerRoleProjectionFenceStore) Read(context.Context, [32]byte, uint64) ([]byte, bool, error) {
	s.reads++
	return nil, false, nil
}

func (s *providerRoleProjectionFenceStore) Write(context.Context, [32]byte, uint64, []byte, time.Duration) (bool, error) {
	s.writes++
	return false, nil
}
