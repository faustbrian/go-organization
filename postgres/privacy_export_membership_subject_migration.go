package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// MembershipSubjectIndexMigrationSource adds an optional all-state subject
// access path after the installed organization migrations. Allocate a permanent
// unused Version in the same runner namespace/history. Old history, the active-
// only subject index and every membership row remain unchanged.
//
// Install this schema predecessor before a reader that requires it. The one
// forward-only index build runs concurrently outside any transaction; interrupted
// or invalid builds require explicit catalog/ledger reconciliation before retry.
// This source enables no reader and establishes no immutable privacy-export cut.
type MembershipSubjectIndexMigrationSource struct{ Version migrations.Version }

// Load returns one detached, nontransactional migration without storage IO.
func (s MembershipSubjectIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "organization_membership_subject", migrations.TransactionModeNone, membershipSubjectIndexSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

const membershipSubjectIndexSQL = `CREATE INDEX CONCURRENTLY organization_membership_subject
ON organization.memberships(tenant_id,user_id,organization_id);`
