package credentialauthority

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
)

type countingClock struct {
	at    time.Time
	calls atomic.Int64
}

func (c *countingClock) Now() time.Time {
	c.calls.Add(1)
	return c.at
}

type clockTestOwner struct {
	kernel.FeatureExecutionContributor
}

func TestNewRepositoryWithClockRejectsMissingPrimaryPool(t *testing.T) {
	for _, pool := range []*database.Pool{nil, {}} {
		if repository, err := NewRepositoryWithClock(pool, time.Second, &countingClock{}); repository != nil || !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("missing primary pool accepted", err)
		}
	}
}

func TestRepositoryWithoutClockReturnsNoAuthority(t *testing.T) {
	repository := &Repository{pool: &database.Pool{}, maximum: time.Second}
	query := organization.CredentialAuthorityQuery{TenantID: "tenant", OrganizationID: "org"}
	if observation, err := repository.ObserveCredentialAuthority(t.Context(), query); !errors.Is(err, organization.ErrInvalidInput) || observation != (organization.CredentialAuthorityObservation{}) {
		t.Fatal("clockless reader returned authority", err)
	}
	if err := repository.RequireCredentialAuthority(t.Context(), kernel.Work{}, clockTestOwner{}, organization.CredentialAuthorityObservation{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("clockless repository accepted Work", err)
	}
}

// The fence's first freshness check reads the configured application clock,
// the same clock that stamped the observation, before any database work.
func TestRequireCredentialAuthorityChecksFreshnessWithConfiguredClock(t *testing.T) {
	at := time.Date(2001, time.February, 3, 4, 5, 6, 0, time.UTC)
	observation := organization.CredentialAuthorityObservation{TenantID: "tenant", OrganizationID: "org", Version: 1, CredentialVersion: 1, ReadStartedAt: at, VerifiedAt: at, ValidUntil: at.Add(20 * time.Second)}
	now := &countingClock{at: at.Add(time.Second)}
	repository := &Repository{pool: &database.Pool{}, clock: now, maximum: time.Second}
	// A zero Work cannot pass the scope check, so the fence denies; the clock
	// read shows that the freshness check used the configured clock.
	if err := repository.RequireCredentialAuthority(t.Context(), kernel.Work{}, clockTestOwner{}, observation); !errors.As(err, &identity.ForbiddenError{}) {
		t.Fatal("zero Work fence", err)
	}
	if got := now.calls.Load(); got != 1 {
		t.Fatal("configured clock reads", got)
	}
}
