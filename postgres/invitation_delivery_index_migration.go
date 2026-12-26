package postgres

import (
	"context"
	"math"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// InvitationDeliveryIndexMigrationSource builds
// organization_command_effects_invitation_delivery, the partial
// (tenant, organization) index over the invitation send and resend effects
// that an organization deletion's delivery consumer reads to find every
// invitation delivery of the organization, including a send's delivery that
// a later resend replaced. Apply it after InvitationResendMigrationSource and
// before composing that consumer, which refuses an absent or invalid index.
//
// Version builds the index concurrently and outside a transaction; it scans
// organization.command_effects without blocking writes and rewrites nothing.
// A failed concurrent build must be dropped and rebuilt explicitly. Its SQL
// is fixed, so its checksum is the same in every apply order.
type InvitationDeliveryIndexMigrationSource struct{ Version migrations.Version }

func (s InvitationDeliveryIndexMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	step, err := migrations.NewMigration(s.Version, "organization_command_effects_invitation_delivery", migrations.TransactionModeNone, invitationDeliveryIndexSQL, "")
	if err != nil {
		return nil, organization.ErrUnavailable
	}
	return []migrations.Migration{step}, nil
}

const invitationDeliveryIndexSQL = `CREATE INDEX CONCURRENTLY organization_command_effects_invitation_delivery
ON organization.command_effects(tenant_id,organization_id)
WHERE operation IN ('identity.organization.invitation-send','identity.organization.invitation.resend');`
