// Package credentialauthority supplies uncached primary organization authority
// observations and same-Work fences without a password or session workflow.
package credentialauthority

import (
	"time"

	"github.com/faustbrian/go-clock"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
)

// Repository borrows an already migrated primary pool. It owns no transaction,
// coordinator or background work, and grants no authentication or permission.
// Immutable configuration permits concurrent independent operations; the caller
// retains ownership of pool shutdown.
type Repository struct {
	pool    *database.Pool
	clock   clock.Clock
	maximum time.Duration
}

// NewRepository requires a primary pool and a positive operation budget no
// greater than five seconds. Observations use the system clock. No caches are
// installed.
func NewRepository(pool *database.Pool, maximum time.Duration) (*Repository, error) {
	return NewRepositoryWithClock(pool, maximum, nil)
}

// NewRepositoryWithClock is NewRepository with the application clock that
// timestamps observations and checks their freshness before the database
// fence. A nil clock selects the system clock. The clock must be safe for
// concurrent use. Observations are refused when the clock leads database time
// by more than five seconds, and the database fence always uses database time.
func NewRepositoryWithClock(pool *database.Pool, maximum time.Duration, now clock.Clock) (*Repository, error) {
	if pool == nil || pool.Raw() == nil || maximum <= 0 || maximum > 5*time.Second {
		return nil, organization.ErrInvalidInput
	}
	if now == nil {
		now = clock.System{}
	}
	return &Repository{pool: pool, clock: now, maximum: maximum}, nil
}
