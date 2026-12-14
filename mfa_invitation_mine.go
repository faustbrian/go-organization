package organization

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MFAPasswordInvitationListMineRequest selects only the current completed
// password/MFA cookie recipient and tenant, never another recipient or an
// organization. Limit is 1..200; Cursor is empty or the unchanged returned
// InvitationCursor. The credential is borrowed for this call, never made bearer.
type MFAPasswordInvitationListMineRequest struct {
	TenantID      identity.TenantID
	Credential    session.Credential
	Cursor        InvitationCursor
	Limit         uint32
	CorrelationID string
}

// ListMineMFAPassword lists the current recipient's retained invitations using
// the base service's explicitly configured native password/MFA session owner.
// It shares ListMine's self policy, exact verified-identifier checks, safe page
// and cursor semantics; no organization membership or invitation mutation is
// selected. Both session checks retain the exact cookie and completed factor,
// and final disclosure cannot extend the first observation's freshness.
func (s *InvitationService) ListMineMFAPassword(ctx context.Context, r MFAPasswordInvitationListMineRequest) (InvitationListMineResult, error) {
	if s == nil || s.base == nil {
		return InvitationListMineResult{}, ErrInvalidInput
	}
	reader := MFAPasswordReader{core: s.base}
	request := InvitationListMineRequest{Authentication: Authentication{TenantID: r.TenantID}, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}
	return s.listMine(ctx, request, func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		return reader.authenticate(ctx, r.TenantID, r.Credential)
	})
}

func (MFAPasswordInvitationListMineRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.MFAPasswordInvitationListMineRequest(redacted)")
}
func (MFAPasswordInvitationListMineRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (MFAPasswordInvitationListMineRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
