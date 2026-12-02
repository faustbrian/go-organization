// Package credentialauthority supplies uncached primary organization authority
// observations and same-Work fences without a password or session workflow.
package credentialauthority

import (
	"time"

	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
)

// Repository borrows an already migrated primary pool. It owns no transaction,
// coordinator or background work, and grants no authentication or permission.
// Immutable configuration permits concurrent independent operations; the caller
// retains ownership of pool shutdown.
type Repository struct {
	pool    *database.Pool
	maximum time.Duration
}

// NewRepository requires a primary pool and a positive operation budget no
// greater than five seconds. No defaults or caches are installed.
func NewRepository(pool *database.Pool, maximum time.Duration) (*Repository, error) {
	if pool == nil || pool.Raw() == nil || maximum <= 0 || maximum > 5*time.Second {
		return nil, organization.ErrInvalidInput
	}
	return &Repository{pool: pool, maximum: maximum}, nil
}
