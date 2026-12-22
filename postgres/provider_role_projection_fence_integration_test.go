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
	database "github.com/faustbrian/go-postgres"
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

func TestProviderRoleProjectionDigestPostgres(t *testing.T) {
	f := newOrgFixture(t)
	const tenant identity.TenantID = "org-test-basic"
	f.create(t, string(tenant))
	keys, err := keyring.New(map[string][]byte{"projection-digest": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	configured := func(store organizationpg.ProviderRoleProjectionStore) *organizationpg.Repository {
		t.Helper()
		repo, err := organizationpg.NewRepositoryWithProviderRoleProjection(f.pool, organizationpg.Config{MaximumDuration: time.Second}, organizationpg.ProviderRoleProjectionConfig{
			TenantID: tenant, OrganizationID: metadataOrganization, Store: store, Envelope: crypto, KeyReference: "projection-digest",
		})
		if err != nil {
			t.Fatal(err)
		}
		return repo
	}
	first := &providerRoleProjectionDigestStore{digest: [32]byte{1, 2, 3}}
	second := &providerRoleProjectionDigestStore{digest: [32]byte{3, 2, 1}}
	firstRepo, secondRepo := configured(first), configured(second)
	readerStore := &providerRoleProjectionFenceStore{}
	readerRepo := configured(readerStore)
	plainRepo, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	grantsRepo, err := organizationpg.NewRepositoryWithProviderRoleGrants(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	zero := [32]byte{}
	assertFailure := func(digest [32]byte, err error) {
		t.Helper()
		if err == nil || digest != zero {
			t.Fatalf("failed store identity disclosed a positive digest: %x, %v", digest, err)
		}
	}
	for _, repo := range []*organizationpg.Repository{plainRepo, grantsRepo, readerRepo} {
		digest, err := repo.ProviderRoleProjectionDigest(tenant, metadataOrganization)
		assertFailure(digest, err)
		view, err := repo.Read(f.ctx, organization.Query{Operation: organization.Get, TenantID: tenant, OrganizationID: metadataOrganization, ActorID: "owner"})
		if err != nil || !view.Organization.Active || view.Organization.Version != 1 {
			t.Fatalf("optional lifecycle identity changed existing reader behavior: %+v, %v", view, err)
		}
	}

	// Store identity is immutable configuration, not authority or transport IO.
	// A closed database makes an accidental SQL dependency fail visibly.
	if err := f.pool.Shutdown(f.ctx); err != nil {
		t.Fatal(err)
	}
	t.Run("exact_selected_store_identity_without_io", func(t *testing.T) {
		gotFirst, err := firstRepo.ProviderRoleProjectionDigest(tenant, metadataOrganization)
		if err != nil || gotFirst != first.digest {
			t.Fatalf("first selected store identity: %x, %v", gotFirst, err)
		}
		gotSecond, err := secondRepo.ProviderRoleProjectionDigest(tenant, metadataOrganization)
		if err != nil || gotSecond != second.digest || gotSecond == gotFirst {
			t.Fatalf("different selected store reused another deployment's identity: %x, %v", gotSecond, err)
		}
		if first.calls != 1 || second.calls != 1 {
			t.Fatal("digest did not come directly from each exact selected store")
		}
	})
	t.Run("invalid_or_other_scope_never_reads_identity", func(t *testing.T) {
		before := first.calls
		for _, scope := range []organization.CredentialAuthorityQuery{
			{TenantID: "org-test-scope", OrganizationID: metadataOrganization},
			{TenantID: tenant, OrganizationID: "other"},
			{TenantID: tenant},
			{OrganizationID: metadataOrganization},
			{TenantID: " invalid", OrganizationID: metadataOrganization},
			{TenantID: tenant, OrganizationID: "invalid "},
		} {
			digest, err := firstRepo.ProviderRoleProjectionDigest(scope.TenantID, scope.OrganizationID)
			assertFailure(digest, err)
		}
		var absent *organizationpg.Repository
		digest, err := absent.ProviderRoleProjectionDigest(tenant, metadataOrganization)
		assertFailure(digest, err)
		digest, err = (&organizationpg.Repository{}).ProviderRoleProjectionDigest(tenant, metadataOrganization)
		assertFailure(digest, err)
		if first.calls != before {
			t.Fatal("denied scope reached the selected store's identity")
		}
	})
	t.Run("zero_or_failed_identity_returns_zero", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			digest [32]byte
			err    error
		}{
			{"zero_without_error", zero, nil},
			{"zero_with_error", zero, errors.New("store identity unavailable")},
			{"positive_with_error", [32]byte{9}, errors.New("store identity invalid")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				first.digest, first.err = tc.digest, tc.err
				before := first.calls
				digest, err := firstRepo.ProviderRoleProjectionDigest(tenant, metadataOrganization)
				assertFailure(digest, err)
				if first.calls != before+1 {
					t.Fatal("failed store identity was retried or replaced")
				}
			})
		}
	})
	for _, store := range []*providerRoleProjectionFenceStore{&first.providerRoleProjectionFenceStore, &second.providerRoleProjectionFenceStore, readerStore} {
		if len(store.epochs) != 0 || store.reads != 0 || store.writes != 0 {
			t.Fatal("structural store identity performed projection transport IO")
		}
	}
}

func TestWithProviderRoleProjectionFromPostgres(t *testing.T) {
	f := newOrgFixture(t, organizationpg.DynamicRoleMigrationSource{Version: 305},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 306},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 307},
		organizationpg.CredentialAuthorityMigrationSource{Version: 308})
	f.dynamicRoles = customRoleConfig()
	f.compose(t)
	const tenant identity.TenantID = "org-test-basic"
	f.create(t, string(tenant))
	f.add(t, string(tenant), "member", organization.RoleMember, 1)
	commitRole(t, f, prepareRole(t, f, 2), nil)
	seedProviderRoleGrant(t, f, "copy-provider", []string{"reader"})
	sourcePool, err := database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 1, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = f.database
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sourcePool.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	})
	keys, err := keyring.New(map[string][]byte{"projection-copy": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	store := &providerRoleProjectionCopyStore{providerRoleProjectionTransport: providerRoleProjectionTransport{entries: make(map[[32]byte][]byte)}, digest: [32]byte{7, 8, 9}}
	source, err := organizationpg.NewRepositoryWithProviderRoleProjection(sourcePool, organizationpg.Config{MaximumDuration: time.Nanosecond}, organizationpg.ProviderRoleProjectionConfig{
		TenantID: tenant, OrganizationID: metadataOrganization, Store: store, Envelope: crypto, KeyReference: "projection-copy",
	})
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := sourcePool.Shutdown(f.ctx); err != nil {
		t.Fatal(err)
	}
	before := f.pool.Stats().AcquireCount
	selected, err := receiver.WithProviderRoleProjectionFrom(source)
	if err != nil || selected == nil || selected == receiver || selected == source {
		t.Fatalf("projection selection did not create a detached receiver: %p, %v", selected, err)
	}
	if f.pool.Stats().AcquireCount != before || store.epoch != 0 || store.hits != 0 || store.misses != 0 || store.writes != 0 {
		t.Fatal("projection selection performed database or transport IO")
	}
	for _, repo := range []*organizationpg.Repository{source, selected} {
		digest, err := repo.ProviderRoleProjectionDigest(tenant, metadataOrganization)
		if err != nil || digest != store.digest {
			t.Fatalf("selected store identity was not retained: %x, %v", digest, err)
		}
	}
	if digest, err := receiver.ProviderRoleProjectionDigest(tenant, metadataOrganization); err == nil || digest != ([32]byte{}) {
		t.Fatal("projection selection mutated the original receiver", err)
	}
	query := organization.Query{Operation: organization.CheckPermission, TenantID: tenant, OrganizationID: metadataOrganization, ActorID: "member", Limit: 10}
	for range 2 {
		ctx, cancel := context.WithTimeout(f.ctx, time.Second)
		view, err := selected.Read(ctx, query)
		cancel()
		if err != nil || len(view.DynamicRoles) != 1 || view.DynamicRoles[0].ID != "reader" {
			t.Fatalf("detached receiver did not select provider grants with its own live primary and budget: %+v, %v", view.DynamicRoles, err)
		}
	}
	if store.writes != 1 || store.hits != 1 {
		t.Fatal("selected store, envelope and key did not preserve authenticated projection reads")
	}
	view, err := receiver.Read(f.ctx, query)
	if err != nil || len(view.DynamicRoles) != 0 {
		t.Fatal("projection copy changed the original receiver's unselected grant behavior", err)
	}
	observed, err := selected.AdvanceProviderRoleProjection(f.ctx, tenant, metadataOrganization)
	if err != nil || observed.Version != 3 || observed.CredentialVersion != 1 || observed.Actor != (organization.Member{}) || observed.Validate(organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization}, time.Now()) != nil {
		t.Fatalf("selected projection used the source's closed pool or tiny authority budget: %+v, %v", observed, err)
	}
	if observed, err := receiver.AdvanceProviderRoleProjection(f.ctx, tenant, metadataOrganization); err == nil || observed != (organization.CredentialAuthorityObservation{}) {
		t.Fatal("original receiver acquired a projection default", err)
	}
	for _, scope := range []organization.CredentialAuthorityQuery{{TenantID: "org-test-scope", OrganizationID: metadataOrganization}, {TenantID: tenant, OrganizationID: "other"}} {
		if digest, err := selected.ProviderRoleProjectionDigest(scope.TenantID, scope.OrganizationID); err == nil || digest != ([32]byte{}) {
			t.Fatal("copied projection escaped its selected scope", err)
		}
	}
	var absent *organizationpg.Repository
	for _, pair := range [][2]*organizationpg.Repository{{absent, source}, {&organizationpg.Repository{}, source}, {receiver, absent}, {receiver, &organizationpg.Repository{}}, {receiver, receiver}} {
		if got, err := pair[0].WithProviderRoleProjectionFrom(pair[1]); err == nil || got != nil {
			t.Fatal("invalid receiver or unconfigured source produced a repository", err)
		}
	}
}

type providerRoleProjectionCopyStore struct {
	providerRoleProjectionTransport
	digest [32]byte
}

func (s *providerRoleProjectionCopyStore) LifecycleProjectionDigest() ([32]byte, error) {
	return s.digest, nil
}

type providerRoleProjectionDigestStore struct {
	providerRoleProjectionFenceStore
	digest [32]byte
	err    error
	calls  int
}

func (s *providerRoleProjectionDigestStore) LifecycleProjectionDigest() ([32]byte, error) {
	s.calls++
	return s.digest, s.err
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

// The final freshness check after the projection advance uses the same
// configured application clock that stamped the observation, so a clock that
// leads real time, within the permitted stamp lead, still advances.
func TestAdvanceProviderRoleProjectionUsesConfiguredClock(t *testing.T) {
	f := newOrgFixture(t, organizationpg.DynamicRoleMigrationSource{Version: 305},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 306},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 307},
		organizationpg.CredentialAuthorityMigrationSource{Version: 308})
	const tenant identity.TenantID = "org-test-basic"
	f.create(t, string(tenant))
	keys, err := keyring.New(map[string][]byte{"projection-fence": make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	store := &providerRoleProjectionFenceStore{advance: func(_ context.Context, epoch uint64) (uint64, error) { return epoch, nil }}
	app := offsetClock(2 * time.Second)
	repo, err := organizationpg.NewRepositoryWithProviderRoleProjection(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: app}, organizationpg.ProviderRoleProjectionConfig{
		TenantID: tenant, OrganizationID: metadataOrganization, Store: store, Envelope: crypto, KeyReference: "projection-fence",
	})
	if err != nil {
		t.Fatal(err)
	}
	q := organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization}
	before := app.Now()
	o, err := repo.AdvanceProviderRoleProjection(f.ctx, tenant, metadataOrganization)
	if err != nil || o.ReadStartedAt.Before(before) || o.Validate(q, app.Now()) != nil || len(store.epochs) != 1 {
		t.Fatalf("leading application clock refused its own projection advance: %+v, %v", o, err)
	}
}
