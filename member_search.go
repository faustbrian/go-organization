package organization

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// Every legal raw UserID excludes ASCII space, so this framing cannot reserve
// or reinterpret an imported ID. Only selected search treats it as a locator.
const memberSearchCursorPrefix = "member-search-v1: "

type memberListSelection struct {
	search string
	after  identity.UserID
	scope  [32]byte
}

func prepareMemberListSelection(r ReadRequest, op Operation) (memberListSelection, error) {
	out := memberListSelection{search: r.Search, after: r.Cursor}
	if len(r.Search) > 128 || !utf8.ValidString(r.Search) || strings.ContainsRune(r.Search, 0) || op != ListMembers && r.Search != "" {
		return memberListSelection{}, ErrInvalidInput
	}
	if r.Search == "" {
		return out, nil
	}
	if r.Cursor == "" {
		return out, nil
	}
	if len(r.Cursor) > 512 || !strings.HasPrefix(string(r.Cursor), memberSearchCursorPrefix) {
		return memberListSelection{}, ErrInvalidInput
	}
	after, scope, err := parseOrganizationCursor(OrganizationCursor(strings.TrimPrefix(string(r.Cursor), memberSearchCursorPrefix)))
	out.after, out.scope = identity.UserID(after), scope
	return out, err
}

func (s *Service) memberSearchCursorScope(tenant identity.TenantID, actor identity.UserID, org ID, search string) [32]byte {
	// This is the existing non-authorizing locator frame, not retained search
	// state. Every page still authenticates and checks current membership/policy.
	base := s.organizationCursorScope(tenant, actor)
	h := sha256.New()
	_, _ = h.Write([]byte("organization.member.list.search.cursor.v1\x00"))
	_, _ = h.Write(base[:])
	var width [2]byte
	for _, value := range []string{string(org), search} {
		binary.BigEndian.PutUint16(width[:], uint16(len(value)))
		_, _ = h.Write(width[:])
		_, _ = h.Write([]byte(value))
	}
	var scope [32]byte
	copy(scope[:], h.Sum(nil))
	return scope
}
