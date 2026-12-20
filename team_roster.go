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

// TeamRosterCursor is a non-authorizing opaque current-page locator, not a raw
// UserID or membership grant. Return it unchanged within the original scope.
type TeamRosterCursor string

// TeamRosterRequest selects only the authenticated human's current team roster.
// Current team membership or original manager authority remains required. Limit
// is 1..200; Cursor is empty or an original returned continuation of at most 512
// bytes. No caller target or alternate session selector is available.
type TeamRosterRequest struct {
	Authentication         Authentication
	OrganizationID, TeamID ID
	Cursor                 TeamRosterCursor
	Limit                  uint32
	CorrelationID          string
}

// TeamRosterPage owns its bounded current membership rows. An empty NextCursor
// is the observed end, not a retained snapshot or authority to access a team.
type TeamRosterPage struct {
	Members    []TeamMember
	NextCursor TeamRosterCursor
}

// TeamRosterQuery is a trusted primary query after actual session admission.
// It grants no authentication or permission. Readers must retain current actor,
// own-team/manager, exact tenant/organization/team and member-version checks.
type TeamRosterQuery struct {
	TenantID       identity.TenantID
	ActorID        identity.UserID
	OrganizationID ID
	TeamID         ID
	After          identity.UserID
	Limit          uint32
}

// TeamRosterReader is an additive optional existing-repository capability.
// Return at most Limit active current bindings in ascending bytewise UserID
// order, plus the exclusive last-visible NextTeamCursor when more remain.
// Team, Organization and Actor snapshots must be complete current authority
// inputs, independently owned and uncached. Honor ctx and release rows/locks.
type TeamRosterReader interface {
	ReadTeamRoster(context.Context, TeamRosterQuery) (View, error)
}

// ListTeamRoster selects scoped catalog paging without changing ListTeamMembers'
// legacy raw UserID cursor and 100-row contract. Every page retains original
// session, native current membership and team.member-list policy admission.
func (s *Service) ListTeamRoster(ctx context.Context, r TeamRosterRequest) (out TeamRosterPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = TeamRosterPage{}, ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || r.Limit < 1 || r.Limit > 200 {
		return out, ErrInvalidInput
	}
	after, requestedScope, err := parseTeamRosterCursor(r.Cursor)
	if err != nil {
		return out, err
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	reader, selected := s.repository.(TeamRosterReader)
	var firstTeam Team
	read := func(ctx context.Context, q Query) (View, error) {
		if !selected || nilValue(reader) {
			return View{}, ErrUnavailable
		}
		view, err := reader.ReadTeamRoster(ctx, TeamRosterQuery{TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, TeamID: q.TeamID, After: identity.UserID(q.TeamCursor), Limit: q.Limit})
		if err != nil {
			return View{}, err
		}
		if !validTeam(view.Team, q.TenantID, q.OrganizationID) || view.Team.ID != q.TeamID {
			return View{}, ErrForbidden
		}
		if firstTeam.Version == 0 {
			firstTeam = view.Team
		} else if firstTeam != view.Team {
			// The selected roster also fences the team generation across policy.
			return View{}, ErrForbidden
		}
		return view, nil
	}
	raw := TeamReadRequest{Authentication: r.Authentication, OrganizationID: r.OrganizationID, TeamID: r.TeamID, Cursor: string(after), Limit: r.Limit, CorrelationID: r.CorrelationID}
	view, err := s.readTeamsBounded(bounded, raw, ListTeamMembers, 200, func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		return s.authenticate(ctx, r.Authentication)
	}, read)
	if err != nil {
		return out, err
	}
	scope := s.teamRosterScope(view)
	if r.Cursor != "" && requestedScope != scope {
		return out, ErrInvalidInput
	}
	if err := bounded.Err(); err != nil {
		return out, err
	}
	out.Members = slices.Clone(view.TeamMembers)
	if view.NextTeamCursor != "" {
		out.NextCursor = TeamRosterCursor(teamRosterCursorPrefix + string(encodeOrganizationCursor(scope, ID(view.NextTeamCursor))))
	}
	return out, nil
}

// ASCII space is excluded from all legal raw UserIDs, keeping representations
// disjoint even though this additive request never accepts a raw-ID cursor.
const teamRosterCursorPrefix = "team-roster-v1: "

func parseTeamRosterCursor(cursor TeamRosterCursor) (identity.UserID, [32]byte, error) {
	if cursor == "" {
		return "", [32]byte{}, nil
	}
	if len(cursor) > 512 || !strings.HasPrefix(string(cursor), teamRosterCursorPrefix) {
		return "", [32]byte{}, ErrInvalidInput
	}
	after, scope, err := parseOrganizationCursor(OrganizationCursor(strings.TrimPrefix(string(cursor), teamRosterCursorPrefix)))
	return identity.UserID(after), scope, err
}

func (s *Service) teamRosterScope(view View) [32]byte {
	base := s.organizationCursorScope(view.Organization.TenantID, view.Actor.UserID)
	h := sha256.New()
	_, _ = h.Write([]byte("organization.team.member-list.cursor.v1\x00"))
	_, _ = h.Write(base[:])
	var width [2]byte
	for _, value := range []string{string(view.Organization.ID), string(view.Team.ID), string(view.Actor.Role)} {
		binary.BigEndian.PutUint16(width[:], uint16(len(value)))
		_, _ = h.Write(width[:])
		_, _ = h.Write([]byte(value))
	}
	var version [8]byte
	for _, value := range []uint64{view.Organization.Version, view.Team.Version, view.Actor.Version, view.Actor.AuthorizationVersion, s.config.Teams.Version, s.config.Teams.LifecycleVersion} {
		binary.BigEndian.PutUint64(version[:], value)
		_, _ = h.Write(version[:])
	}
	var scope [32]byte
	copy(scope[:], h.Sum(nil))
	return scope
}
