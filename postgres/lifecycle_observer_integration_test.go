//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

type retirementCall struct {
	tenant identity.TenantID
	org    organization.ID
}

type recordingObserver struct {
	mu    sync.Mutex
	calls []retirementCall
	err   error
	panic bool
	block bool
}

// err, panic and block are fixed before the observer is shared; only calls
// needs the lock.
func (o *recordingObserver) OrganizationRetired(ctx context.Context, tenant identity.TenantID, org organization.ID) error {
	o.mu.Lock()
	o.calls = append(o.calls, retirementCall{tenant, org})
	o.mu.Unlock()
	if o.panic {
		panic("observer failure")
	}
	if o.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return o.err
}

func (o *recordingObserver) seen() []retirementCall {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]retirementCall(nil), o.calls...)
}

// A committed archive tells every lifecycle observer once, after commit, with
// the exact tenant and organization. Restore tells nobody, and an observer
// error never turns a committed archive into a failure.
func TestLifecycleObserverSeesCommittedArchive(t *testing.T) {
	f := newOwnerFixture(t, true)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	observer := &recordingObserver{}
	failing := &recordingObserver{err: errors.New("observer unavailable")}
	panicking := &recordingObserver{panic: true}
	slow, slower, slowest := &recordingObserver{block: true}, &recordingObserver{block: true}, &recordingObserver{block: true}
	config := f.configuration
	config.LifecycleObservers = []organizationpg.LifecycleObserver{failing, panicking, slow, slower, slowest, observer}
	service, err := organizationpg.NewService(f.participant, config)
	if err != nil {
		t.Fatal(err)
	}
	f.service = service
	want := retirementCall{identity.TenantID(tenant), metadataOrganization}
	started := time.Now()
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Archive), nil)
	// Three cooperative blocking observers share one deadline and are joined:
	// about 1 x MaximumDuration in total, where sequential waits would take 3 x.
	if elapsed := time.Since(started); elapsed >= 2*config.Core.MaximumDuration {
		t.Fatalf("blocking observers held the archive for %s", elapsed)
	}
	if len(panicking.seen()) != 1 || len(slow.seen()) != 1 || len(slower.seen()) != 1 || len(slowest.seen()) != 1 {
		t.Fatal("panicking or blocking observer was not called once")
	}
	if calls := observer.seen(); len(calls) != 1 || calls[0] != want {
		t.Fatalf("archive observers: %+v, want one %+v", calls, want)
	}
	if calls := failing.seen(); len(calls) != 1 || calls[0] != want {
		t.Fatalf("failing observer: %+v", calls)
	}
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Restore), nil)
	if calls := observer.seen(); len(calls) != 1 {
		t.Fatalf("restore notified a retirement: %+v", calls)
	}
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Archive), nil)
	if calls := observer.seen(); len(calls) != 2 || calls[1] != want {
		t.Fatalf("second archive observers: %+v", calls)
	}
}

// The keyed OperationService.Archive executes without the Service-level
// notification and notifies once itself: one call per observer on the first
// run and one more on an exact retry, never two for one call.
func TestLifecycleObserverKeyedArchiveNotifiesOncePerCall(t *testing.T) {
	f := newOwnerFixture(t, true)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	first, second := &recordingObserver{}, &recordingObserver{}
	config := f.configuration
	config.LifecycleObservers = []organizationpg.LifecycleObserver{first, second}
	service, err := organizationpg.NewService(f.participant, config)
	if err != nil {
		t.Fatal(err)
	}
	f.service = service
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("lifecycle_observer_operations")
	if err != nil {
		t.Fatal(err)
	}
	history, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: f.history, Version: 340}, Version: 341}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(history[len(f.history):]), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal(err)
	}
	query := kernel.CommandQueryPolicy{Authorization: fixturePolicy{}, Clock: clock.System{}, PolicyVersion: 1}
	keys, err := kernel.NewRequestKeyConfig("lifecycle-observer-operations", [32]byte{0x61}, query)
	if err != nil {
		t.Fatal(err)
	}
	custody, err := organizationpg.NewOperationCustodyConfig("observer", map[string][]byte{"observer": bytes.Repeat([]byte{0x62}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := organizationpg.NewOperationService(service, organizationpg.OperationServiceConfig{ConfigurationID: "lifecycle-observer-operations", Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x63}}, QueryPolicy: &query, AdmissionPolicy: &query}, RequestKeys: keys, Custody: custody, NewOrganizationID: func(context.Context) (organization.ID, error) { return "", organization.ErrUnavailable }})
	if err != nil {
		t.Fatal(err)
	}
	owner := f.auth(tenant, "owner")
	key, err := identity.NewIdempotencyKey([]byte("keyed-archive-observer"))
	if err != nil {
		t.Fatal(err)
	}
	v := lifecycleSnapshot(t, f, tenant)
	request := organization.LifecycleOperationRequest{Authentication: owner, IdempotencyKey: key, OrganizationID: metadataOrganization, OrganizationVersion: v.Organization.Version, Reason: "maintenance", CorrelationID: "keyed-archive", Proof: issueLifecycleProof(t, f.ctx, f.proofOwner, owner, identity.UserID(transferUser("owner")), 1, organization.Archive)}
	want := retirementCall{identity.TenantID(tenant), metadataOrganization}
	for run, calls := range []int{1, 2} {
		out, err := operations.Archive(f.ctx, request, "127.0.0.1")
		if err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("keyed archive", run, err)
		}
		for _, observer := range []*recordingObserver{first, second} {
			if seen := observer.seen(); len(seen) != calls || seen[calls-1] != want {
				t.Fatalf("keyed archive run %d notified %+v, want %d calls", run, seen, calls)
			}
		}
	}
}
