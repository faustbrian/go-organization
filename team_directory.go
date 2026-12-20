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

// TeamDirectoryCursor is a non-authorizing opaque current-page locator, not a
// raw TeamID or authority grant. Return it unchanged within the original scope.
type TeamDirectoryCursor string

// TeamDirectoryRequest selects manager-only team.list paging with the original
// authenticated session/current membership/policy. Limit is1..200 and Cursor
// is empty or an original returned continuation of at most512 bytes.
type TeamDirectoryRequest struct {
	Authentication Authentication
	OrganizationID ID
	Cursor         TeamDirectoryCursor
	Limit          uint32
	CorrelationID  string
}

// TeamDirectoryPage owns its bounded current team metadata. Empty NextCursor
// is the observed end, not a retained snapshot or a permission lease.
type TeamDirectoryPage struct {
	Teams      []Team
	NextCursor TeamDirectoryCursor
}

// TeamDirectoryQuery is a trusted primary query after actual session admission;
// it grants no authentication or permission and fixes the team.list operation.
type TeamDirectoryQuery struct {
	TenantID       identity.TenantID
	ActorID        identity.UserID
	OrganizationID ID
	After          ID
	Limit          uint32
}

// TeamDirectoryReader is an additive optional existing-repository capability.
// Return at most Limit current teams in ascending bytewise TeamID order, plus
// the exclusive last-visible NextTeamCursor when more remain. Organization and
// Actor must be complete current authority inputs. Honor ctx and release rows.
type TeamDirectoryReader interface {
	ReadTeamDirectory(context.Context, TeamDirectoryQuery) (View, error)
}

// ListTeamDirectory selects scoped catalog paging without changing ListTeams'
// legacy raw TeamID cursor/100 ceiling or its original manager admission owner.
func (s *Service) ListTeamDirectory(ctx context.Context, r TeamDirectoryRequest) (out TeamDirectoryPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = TeamDirectoryPage{}, ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || r.Limit < 1 || r.Limit > 200 {
		return out, ErrInvalidInput
	}
	after, requestedScope, err := parseTeamDirectoryCursor(r.Cursor)
	if err != nil {
		return out, err
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	reader, selected := s.repository.(TeamDirectoryReader)
	read := func(ctx context.Context, q Query) (View, error) {
		if !selected || nilValue(reader) {
			return View{}, ErrUnavailable
		}
		return reader.ReadTeamDirectory(ctx, TeamDirectoryQuery{TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, After: ID(q.TeamCursor), Limit: q.Limit})
	}
	raw := TeamReadRequest{Authentication: r.Authentication, OrganizationID: r.OrganizationID, Cursor: string(after), Limit: r.Limit, CorrelationID: r.CorrelationID}
	view, err := s.readTeamsBounded(bounded, raw, ListTeams, 200, func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		return s.authenticate(ctx, r.Authentication)
	}, read)
	if err != nil {
		return out, err
	}
	scope := s.teamDirectoryScope(view)
	if r.Cursor != "" && requestedScope != scope {
		return out, ErrInvalidInput
	}
	if err := bounded.Err(); err != nil {
		return out, err
	}
	out.Teams = slices.Clone(view.Teams)
	if view.NextTeamCursor != "" {
		out.NextCursor = TeamDirectoryCursor(teamDirectoryCursorPrefix + string(encodeOrganizationCursor(scope, ID(view.NextTeamCursor))))
	}
	return out, nil
}

// ASCII space is excluded from all legal raw IDs, so selected locators cannot
// collide with imported TeamIDs accepted by the unchanged legacy reader.
const teamDirectoryCursorPrefix = "team-list-v1: "

func parseTeamDirectoryCursor(cursor TeamDirectoryCursor) (ID, [32]byte, error) {
	if cursor == "" {
		return "", [32]byte{}, nil
	}
	if len(cursor) > 512 || !strings.HasPrefix(string(cursor), teamDirectoryCursorPrefix) {
		return "", [32]byte{}, ErrInvalidInput
	}
	return parseOrganizationCursor(OrganizationCursor(strings.TrimPrefix(string(cursor), teamDirectoryCursorPrefix)))
}

func (s *Service) teamDirectoryScope(view View) [32]byte {
	base := s.organizationCursorScope(view.Organization.TenantID, view.Actor.UserID)
	h := sha256.New()
	_, _ = h.Write([]byte("organization.team.list.cursor.v1\x00"))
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
