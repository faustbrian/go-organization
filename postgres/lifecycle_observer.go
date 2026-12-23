package postgres

import (
	"context"
	"sync"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// LifecycleObserver is told, after an organization's archive committed, that
// credentials issued before it may be retired durably. It is best-effort only.
// It runs outside the command's transaction, after commit, once per committed
// result returned to a caller, an exact keyed retry included. All observers
// run concurrently under one deadline of Core.MaximumDuration and the caller
// waits until every one has returned. Panics are contained. An observer's
// error never changes the committed result, and a crash can skip it, so a
// durable consumer must run its own reconciliation. Implementations must be
// idempotent and must return promptly once their context is cancelled: this
// is a hard contract, and an observer that ignores cancellation violates it
// and delays the archive's response by as long as it runs.
type LifecycleObserver interface {
	OrganizationRetired(ctx context.Context, tenant identity.TenantID, org organization.ID) error
}

// notifyRetired runs every observer in its own goroutine under the shared
// deadline and joins them all before returning, so no goroutine outlives the
// call. The archive is committed: an observer failure is left to its own
// reconciliation, never reported.
func (s *Service) notifyRetired(ctx context.Context, tenant identity.TenantID, result organization.StoreResult) {
	if s == nil || len(s.config.LifecycleObservers) == 0 || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.Receipt.Binding.RecordID == "" {
		return
	}
	org := organization.ID(result.Receipt.Binding.RecordID)
	//glippy:ignore context/no-background -- the committed archive's best-effort observers outlive caller cancellation but keep their own deadline.
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.config.Core.MaximumDuration)
	defer cancel()
	var observers sync.WaitGroup
	for _, observer := range s.config.LifecycleObservers {
		if observer == nil {
			continue
		}
		observers.Go(func() {
			defer func() { _ = recover() }()
			_ = observer.OrganizationRetired(bounded, tenant, org)
		})
	}
	observers.Wait()
}
