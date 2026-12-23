//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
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

func (o *recordingObserver) OrganizationRetired(ctx context.Context, tenant identity.TenantID, org organization.ID) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.calls = append(o.calls, retirementCall{tenant, org})
	block, panics := o.block, o.panic
	o.mu.Unlock()
	defer o.mu.Lock()
	if panics {
		panic("observer failure")
	}
	if block {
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
	slow := &recordingObserver{block: true}
	config := f.configuration
	config.LifecycleObservers = []organizationpg.LifecycleObserver{failing, panicking, slow, observer}
	service, err := organizationpg.NewService(f.participant, config)
	if err != nil {
		t.Fatal(err)
	}
	f.service = service
	want := retirementCall{identity.TenantID(tenant), metadataOrganization}
	started := time.Now()
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Archive), nil)
	if elapsed := time.Since(started); elapsed > 2*config.Core.MaximumDuration+5*time.Second {
		t.Fatalf("a blocking observer held the archive for %s", elapsed)
	}
	if len(panicking.seen()) != 1 || len(slow.seen()) != 1 {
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
