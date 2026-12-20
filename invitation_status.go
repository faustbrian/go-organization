package organization

import (
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Every legal raw invitation ID excludes ASCII space, so newly emitted
// locators cannot reserve or reinterpret imported legacy IDs.
const invitationStatusCursorPrefix = "invitation-status-v1: "

const legacyInvitationStatusCursorPrefix = "invitation-status-v1."

type invitationListSelection struct {
	statuses []InvitationStatus
	after    ID
	scope    [32]byte
	cutoff   time.Time
}

func prepareInvitationListSelection(r InvitationReadRequest) (invitationListSelection, error) {
	out := invitationListSelection{after: r.Cursor}
	if len(r.Statuses) == 0 {
		return out, nil
	}
	if len(r.Statuses) > 5 {
		return out, ErrInvalidInput
	}
	out.statuses = slices.Clone(r.Statuses)
	slices.Sort(out.statuses)
	for n, status := range out.statuses {
		if status < InvitationPending || status > InvitationRejected || n > 0 && out.statuses[n-1] == status {
			return invitationListSelection{}, ErrInvalidInput
		}
	}
	if r.Cursor == "" {
		return out, nil
	}
	if len(r.Cursor) > 512 {
		return invitationListSelection{}, ErrInvalidInput
	}
	var frame string
	switch {
	case strings.HasPrefix(string(r.Cursor), invitationStatusCursorPrefix):
		frame = strings.TrimPrefix(string(r.Cursor), invitationStatusCursorPrefix)
	case strings.HasPrefix(string(r.Cursor), legacyInvitationStatusCursorPrefix):
		// Already-returned public selected cursors retain their original scope.
		// The empty-status branch never interprets this ambiguous old header.
		frame = strings.TrimPrefix(string(r.Cursor), legacyInvitationStatusCursorPrefix)
	default:
		return invitationListSelection{}, ErrInvalidInput
	}
	var err error
	out.after, out.scope, err = parseOrganizationCursor(OrganizationCursor(frame))
	return out, err
}

func (s *InvitationService) invitationStatusCursorScope(tenant identity.TenantID, actor identity.UserID, org ID, statuses []InvitationStatus) [32]byte {
	// This reuses the existing public locator framing, not a cursor authority or
	// retained snapshot. Every page still authenticates and authorizes its owner.
	base := s.base.organizationCursorScope(tenant, actor)
	h := sha256.New()
	_, _ = h.Write([]byte("organization.invitation.list.status.cursor.v1\x00"))
	_, _ = h.Write(base[:])
	var width [2]byte
	binary.BigEndian.PutUint16(width[:], uint16(len(org)))
	_, _ = h.Write(width[:])
	_, _ = h.Write([]byte(org))
	_, _ = h.Write([]byte{byte(len(statuses))})
	for _, status := range statuses {
		_, _ = h.Write([]byte{byte(status)})
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (s invitationListSelection) contains(status InvitationStatus) bool {
	return len(s.statuses) == 0 || slices.Contains(s.statuses, status)
}
