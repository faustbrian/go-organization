package organization

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
)

// MemberDirectoryCursor is a non-authorizing opaque unfiltered member locator,
// not a raw UserID, searched continuation, snapshot or permission lease.
type MemberDirectoryCursor string

// MemberDirectoryRequest selects only current unfiltered member metadata.
// Limit is1..200 and Cursor is empty or an original returned locator<=512 bytes.
// Search callers retain ListMembers/Search; no PII/target selector is accepted.
type MemberDirectoryRequest struct {
	Authentication Authentication
	OrganizationID ID
	Cursor         MemberDirectoryCursor
	Limit          uint32
	CorrelationID  string
}

// MemberDirectoryPage owns its current scalar membership rows. Empty NextCursor
// is observed EOF, not a retained snapshot or independent authority grant.
type MemberDirectoryPage struct {
	Members    []Member
	NextCursor MemberDirectoryCursor
}

// MemberDirectoryQuery is trusted primary input after actual human admission.
// It fixes unfiltered member.list; ActorID grants no authentication itself.
type MemberDirectoryQuery struct {
	TenantID       identity.TenantID
	ActorID        identity.UserID
	OrganizationID ID
	After          identity.UserID
	Limit          uint32
}

// MemberDirectoryReader is an optional capability on the existing repository.
// Return at most Limit active memberships in bytewise UserID order and the
// exclusive last-visible NextCursor when more remain. Organization/Actor must
// be exact current primary metadata under one unchanged generation across rows.
// Honor ctx and release rows; no identity-name/email/identifier join is selected.
type MemberDirectoryReader interface {
	ReadMemberDirectory(context.Context, MemberDirectoryQuery) (View, error)
}

// ListMemberDirectory selects catalog unfiltered scoped200 paging, preserving
// raw empty-search100 and the existing searched200 APIs and policy owner.
func (s *Service) ListMemberDirectory(ctx context.Context, r MemberDirectoryRequest) (out MemberDirectoryPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = MemberDirectoryPage{}, ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || !safeID(string(r.OrganizationID)) || !safeID(r.CorrelationID) || r.Limit < 1 || r.Limit > 200 {
		return out, ErrInvalidInput
	}
	after, requestedScope, err := parseMemberDirectoryCursor(r.Cursor)
	if err != nil {
		return out, err
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if s.config.ValidateCanonicalID(bounded, r.OrganizationID) != nil {
		return out, ErrInvalidInput
	}
	observed, actor, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	reader, selected := s.repository.(MemberDirectoryReader)
	if !selected || nilValue(reader) {
		return out, ErrUnavailable
	}
	q := MemberDirectoryQuery{TenantID: r.Authentication.TenantID, ActorID: actor, OrganizationID: r.OrganizationID, After: after, Limit: r.Limit}
	read := func() (View, error) {
		view, err := reader.ReadMemberDirectory(bounded, q)
		if err != nil {
			return View{}, publicError(bounded, err)
		}
		if !validView(view, q.TenantID, q.OrganizationID, actor) || len(view.Members) > int(q.Limit) || observed.ValidateAt(s.config.Clock.Now()) != nil {
			return View{}, ErrForbidden
		}
		if !validMemberReadPage(view, q.TenantID, q.OrganizationID, after, q.Limit, "") {
			return View{}, ErrUnavailable
		}
		return view, nil
	}
	before, err := read()
	if err != nil {
		return out, err
	}
	if err := s.authorize(bounded, actor, q.TenantID, q.OrganizationID, before.Organization.Version, ListMembers, r.CorrelationID); err != nil {
		return out, err
	}
	if _, current, err := s.authenticate(bounded, r.Authentication); err != nil || current != actor {
		if err != nil {
			return out, err
		}
		return out, ErrForbidden
	}
	fresh, err := read()
	if err != nil {
		return out, err
	}
	if fresh.Organization != before.Organization || fresh.Actor != before.Actor {
		return out, ErrForbidden
	}
	scope := s.memberDirectoryScope(fresh)
	if r.Cursor != "" && requestedScope != scope {
		return out, ErrInvalidInput
	}
	if err := bounded.Err(); err != nil {
		return out, err
	}
	if observed.ValidateAt(s.config.Clock.Now()) != nil {
		return out, ErrForbidden
	}
	out.Members = slices.Clone(fresh.Members)
	if fresh.NextCursor != "" {
		out.NextCursor = MemberDirectoryCursor(memberDirectoryCursorPrefix + string(encodeOrganizationCursor(scope, ID(fresh.NextCursor))))
	}
	return out, nil
}

// Every legal raw UserID excludes ASCII space. Never reserve or reinterpret
// imported IDs accepted by the unchanged raw and searched readers.
const memberDirectoryCursorPrefix = "member-directory-v1: "

func parseMemberDirectoryCursor(cursor MemberDirectoryCursor) (identity.UserID, [32]byte, error) {
	if cursor == "" {
		return "", [32]byte{}, nil
	}
	if len(cursor) > 512 || !strings.HasPrefix(string(cursor), memberDirectoryCursorPrefix) {
		return "", [32]byte{}, ErrInvalidInput
	}
	after, scope, err := parseOrganizationCursor(OrganizationCursor(strings.TrimPrefix(string(cursor), memberDirectoryCursorPrefix)))
	return identity.UserID(after), scope, err
}

func (s *Service) memberDirectoryScope(view View) [32]byte {
	base := s.organizationCursorScope(view.Organization.TenantID, view.Actor.UserID)
	h := sha256.New()
	_, _ = h.Write([]byte("organization.member.list.directory.cursor.v1\x00"))
	_, _ = h.Write(base[:])
	var width [2]byte
	for _, value := range []string{string(view.Organization.ID), string(view.Actor.Role)} {
		binary.BigEndian.PutUint16(width[:], uint16(len(value)))
		_, _ = h.Write(width[:])
		_, _ = h.Write([]byte(value))
	}
	var version [8]byte
	for _, value := range []uint64{view.Organization.Version, view.Actor.Version, view.Actor.AuthorizationVersion} {
		binary.BigEndian.PutUint64(version[:], value)
		_, _ = h.Write(version[:])
	}
	var scope [32]byte
	copy(scope[:], h.Sum(nil))
	return scope
}

// This is the original member/search row and continuation validation, shared
// unchanged with legacy bearer and opt-in cookie readers.
func validMemberReadPage(view View, tenant identity.TenantID, org ID, after identity.UserID, limit uint32, search string) bool {
	for i, m := range view.Members {
		if !m.Active || !m.Role.Valid() || m.OrganizationID != org || m.TenantID != tenant || !safeID(string(m.UserID)) || m.Version == 0 || m.AuthorizationVersion == 0 || m.UserID <= after || i > 0 && view.Members[i-1].UserID >= m.UserID || !strings.Contains(string(m.UserID), search) {
			return false
		}
	}
	return view.NextCursor == "" || len(view.Members) == int(limit) && view.NextCursor == view.Members[len(view.Members)-1].UserID
}
