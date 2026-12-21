package postgres

import (
	"context"

	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

var _ organization.InvitationGetMineReader = (*InvitationRepository)(nil)

// GetMine selects one invitation from the authenticated current recipient's
// ListMine projection. The original owner-only Get remains separate.
func (s *InvitationService) GetMine(ctx context.Context, request organization.InvitationGetMineRequest) (organization.Invitation, error) {
	if s == nil {
		return organization.Invitation{}, organization.ErrInvalidInput
	}
	return s.root.GetMine(ctx, request)
}

// ReadInvitationMine supplies exactly one possible invitation in the same
// current verified recipient scope as ReadInvitationsMine. It is the native
// trusted storage port, never caller-selected recipient authentication.
func (r *InvitationRepository) ReadInvitationMine(ctx context.Context, q organization.InvitationGetMineQuery) (organization.InvitationListMineSnapshot, error) {
	if r == nil || ctx == nil || r.organizations == nil || !scope(string(q.TenantID)) || !scope(string(q.RecipientID)) || !scope(string(q.ID)) {
		return organization.InvitationListMineSnapshot{}, organization.ErrInvalidInput
	}
	return r.readInvitationsMine(ctx, q.TenantID, q.RecipientID, 1, func(bounded context.Context, ids, versions []string) (pgx.Rows, error) {
		return r.organizations.pool.Raw().Query(bounded, invitationGetMineSQL, string(q.TenantID), string(q.RecipientID), ids, versions, string(q.ID))
	})
}

// The installed tenant/invitation primary key identifies at most one row.
// Apply the same exact recipient and current verified-identifier intersection
// as ListMine before returning that safe row; no history scan or delivery join.
const invitationGetMineSQL = `/* organization.invitation.get-mine */
SELECT i.organization_id,i.invitation_id,i.recipient_user_id,i.recipient_identifier_id,i.recipient_identifier_version::text,i.created_by,i.role,i.state,i.version::text,i.expires_at
FROM organization.invitations i
WHERE i.tenant_id=$1 AND i.recipient_user_id=$2 AND i.invitation_id=$5
AND EXISTS (SELECT 1 FROM unnest($3::text[],$4::text[]) AS verified(identifier_id,identifier_version)
 WHERE i.recipient_identifier_id=verified.identifier_id::identity.directory_id
 AND i.recipient_identifier_version=verified.identifier_version::numeric)`
