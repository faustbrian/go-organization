package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// LifecycleObserver is told, after an organization's archive committed, that
// credentials issued before it may be retired durably. It is best-effort only:
// it runs outside the command's transaction, after commit, once per committed
// result returned to a caller (including an exact retry), under its own
// deadline of Core.MaximumDuration, with panics contained. Its error never
// changes the committed result, and a crash can skip it, so a durable consumer
// must run its own reconciliation. Implementations must be idempotent and
// honor cancellation.
type LifecycleObserver interface {
	OrganizationRetired(ctx context.Context, tenant identity.TenantID, org organization.ID) error
}

func (s *Service) notifyRetired(ctx context.Context, tenant identity.TenantID, result organization.StoreResult) {
	if s == nil || len(s.config.LifecycleObservers) == 0 || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.Receipt.Binding.RecordID == "" {
		return
	}
	org := organization.ID(result.Receipt.Binding.RecordID)
	for _, observer := range s.config.LifecycleObservers {
		if observer != nil {
			s.observe(ctx, observer, tenant, org)
		}
	}
}

// observe runs one observer under its own deadline, detached from the
// caller's cancellation, and contains its panic. The archive is committed: an
// observer failure is left to its own reconciliation, never reported.
func (s *Service) observe(ctx context.Context, observer LifecycleObserver, tenant identity.TenantID, org organization.ID) {
	//glippy:ignore context/no-background -- the committed archive's best-effort observers outlive caller cancellation but keep their own deadline.
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.config.Core.MaximumDuration)
	defer cancel()
	defer func() { _ = recover() }()
	_ = observer.OrganizationRetired(bounded, tenant, org)
}
