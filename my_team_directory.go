package organization

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MyTeamDirectoryCursor is a non-authorizing opaque current-page locator, not a
// raw TeamID or authority grant. Return it unchanged within the original scope.
type MyTeamDirectoryCursor string

// MyTeamDirectoryRequest selects own-team team.list-mine paging with the original
// authenticated session/current membership/policy. Limit is1..200 and Cursor
// is empty or an original returned continuation of at most512 bytes.
type MyTeamDirectoryRequest struct {
	Authentication Authentication
	OrganizationID ID
	Cursor         MyTeamDirectoryCursor
	Limit          uint32
	CorrelationID  string
}

// MyTeamDirectoryPage owns its bounded current team metadata. Empty NextCursor
// is the observed end, not a retained snapshot or a permission lease.
type MyTeamDirectoryPage struct {
	Teams      []Team
	NextCursor MyTeamDirectoryCursor
}

// MyTeamDirectoryQuery is a trusted primary query after actual session admission;
// it grants no authentication or permission and fixes the team.list-mine operation.
type MyTeamDirectoryQuery struct {
	TenantID       identity.TenantID
	ActorID        identity.UserID
	OrganizationID ID
	After          ID
	Limit          uint32
}

// MyTeamDirectoryReader is an additive optional existing-repository capability.
// Return at most Limit current own teams in ascending bytewise TeamID order, plus
// the exclusive last-visible NextTeamCursor when more remain. Organization and
// Actor must be complete current authority inputs. Teams must come only from the
// actual actor's live bindings under the current membership epoch; static
// management roles do not confer MyTeams visibility. Honor ctx and release rows.
type MyTeamDirectoryReader interface {
	ReadMyTeamDirectory(context.Context, MyTeamDirectoryQuery) (View, error)
}

// ListMyTeamDirectory selects scoped catalog paging without changing ListMyTeams'
// legacy raw TeamID cursor/100 ceiling or its original current-member/own-binding owner.
func (s *Service) ListMyTeamDirectory(ctx context.Context, r MyTeamDirectoryRequest) (out MyTeamDirectoryPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = MyTeamDirectoryPage{}, ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || r.Limit < 1 || r.Limit > 200 {
		return out, ErrInvalidInput
	}
	after, requestedScope, err := parseMyTeamDirectoryCursor(r.Cursor)
	if err != nil {
		return out, err
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	reader, selected := s.repository.(MyTeamDirectoryReader)
	read := func(ctx context.Context, q Query) (View, error) {
		if !selected || nilValue(reader) {
			return View{}, ErrUnavailable
		}
		return reader.ReadMyTeamDirectory(ctx, MyTeamDirectoryQuery{TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, After: ID(q.TeamCursor), Limit: q.Limit})
	}
	raw := TeamReadRequest{Authentication: r.Authentication, OrganizationID: r.OrganizationID, Cursor: string(after), Limit: r.Limit, CorrelationID: r.CorrelationID}
	view, err := s.readTeamsBounded(bounded, raw, ListMyTeams, 200, func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		return s.authenticate(ctx, r.Authentication)
	}, read)
	if err != nil {
		return out, err
	}
	scope := s.myTeamDirectoryScope(view)
	if r.Cursor != "" && requestedScope != scope {
		return out, ErrInvalidInput
	}
	if err := bounded.Err(); err != nil {
		return out, err
	}
	out.Teams = slices.Clone(view.Teams)
	if view.NextTeamCursor != "" {
		out.NextCursor = MyTeamDirectoryCursor(myTeamDirectoryCursorPrefix + string(encodeOrganizationCursor(scope, ID(view.NextTeamCursor))))
	}
	return out, nil
}

// ASCII space is excluded from all legal raw IDs, so selected locators cannot
// collide with imported TeamIDs accepted by the unchanged legacy reader.
const myTeamDirectoryCursorPrefix = "my-team-list-v1: "

func parseMyTeamDirectoryCursor(cursor MyTeamDirectoryCursor) (ID, [32]byte, error) {
	if cursor == "" {
		return "", [32]byte{}, nil
	}
	if len(cursor) > 512 || !strings.HasPrefix(string(cursor), myTeamDirectoryCursorPrefix) {
		return "", [32]byte{}, ErrInvalidInput
	}
	return parseOrganizationCursor(OrganizationCursor(strings.TrimPrefix(string(cursor), myTeamDirectoryCursorPrefix)))
}

func (s *Service) myTeamDirectoryScope(view View) [32]byte {
	base := s.organizationCursorScope(view.Organization.TenantID, view.Actor.UserID)
	h := sha256.New()
	_, _ = h.Write([]byte("organization.team.list-mine.cursor.v1\x00"))
	_, _ = h.Write(base[:])
	var width [2]byte
	for _, value := range []string{string(view.Organization.ID), string(view.Actor.Role)} {
		binary.BigEndian.PutUint16(width[:], uint16(len(value)))
		_, _ = h.Write(width[:])
		_, _ = h.Write([]byte(value))
	}
	var version [8]byte
	for _, value := range []uint64{view.Organization.Version, view.Actor.Version, view.Actor.AuthorizationVersion, s.config.Teams.Version, s.config.Teams.LifecycleVersion} {
		binary.BigEndian.PutUint64(version[:], value)
		_, _ = h.Write(version[:])
	}
	var scope [32]byte
	copy(scope[:], h.Sum(nil))
	return scope
}
