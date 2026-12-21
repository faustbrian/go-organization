package organization

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// InvitationGetMineRequest selects one invitation from the authenticated
// recipient's current ListMine projection. ID is the tenant-unique invitation
// ID; it is a locator, not evidence of recipient or invitation authority.
type InvitationGetMineRequest struct {
	Authentication Authentication
	ID             ID
	CorrelationID  string
}

// InvitationGetMineQuery is the trusted storage selection for one current
// recipient-owned invitation. The service derives RecipientID through the
// same authentication as ListMine; the caller cannot supply a recipient.
type InvitationGetMineQuery struct {
	TenantID    identity.TenantID
	RecipientID identity.UserID
	ID          ID
}

// InvitationGetMineReader optionally selects exact detail from the same
// primary verified-identifier projection as InvitationListMineReader. Return
// the same complete current identifier set and epoch, with zero or one matching
// invitation. No membership, address, proof or delivery metadata is selected.
type InvitationGetMineReader interface {
	InvitationListMineReader
	ReadInvitationMine(context.Context, InvitationGetMineQuery) (InvitationListMineSnapshot, error)
}

// GetMine reads exactly one safe invitation using the existing ListMine
// self policy and the same current-session and directory rechecks. It is not
// the organization manager's Get: no new permission or delivery projection is
// selected. An absent invitation within the recipient's current verified
// scope returns ErrForbidden and a zero result.
func (s *InvitationService) GetMine(ctx context.Context, r InvitationGetMineRequest) (out Invitation, err error) {
	defer func() {
		if recover() != nil {
			out, err = Invitation{}, ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || !safeID(string(r.ID)) || !safeID(r.CorrelationID) {
		return out, ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.base.config.MaximumDuration)
	defer cancel()
	if s.base.config.ValidateCanonicalID(bounded, r.ID) != nil {
		return out, ErrInvalidInput
	}
	authenticate := func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		return s.base.authenticate(ctx, r.Authentication)
	}
	observed, actor, err := authenticate(bounded)
	if err != nil {
		return out, err
	}
	reader, ok := s.repository.(InvitationGetMineReader)
	if !ok || nilValue(reader) {
		return out, ErrUnavailable
	}
	q := InvitationGetMineQuery{TenantID: r.Authentication.TenantID, RecipientID: actor, ID: r.ID}
	selected, now, err := s.readCurrentInvitationsMine(bounded, observed, invitationMineRead{
		query:   InvitationListMineQuery{TenantID: q.TenantID, RecipientID: q.RecipientID, Limit: 1},
		exactID: q.ID, correlationID: r.CorrelationID, authenticate: authenticate,
		read: func(ctx context.Context) (InvitationListMineSnapshot, error) {
			return reader.ReadInvitationMine(ctx, q)
		},
	})
	if err != nil {
		return out, err
	}
	if len(selected.Invitations) == 0 {
		return out, ErrForbidden
	}
	return projectMineInvitation(selected.Invitations[0], now), nil
}
