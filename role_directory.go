package organization

import (
	"context"
	"encoding/json"
	"slices"

	identity "github.com/faustbrian/go-identity"
)

// RoleDirectoryKind distinguishes actual static identity from persisted dynamic
// snapshots. Neither kind is an authorization decision or assignment claim.
type RoleDirectoryKind uint8

const (
	RoleDirectoryStatic RoleDirectoryKind = iota + 1
	RoleDirectoryDynamic
)

// StaticRoleDescriptor is a scoped descriptor of the existing closed Role enum.
// PolicyID/PolicyVersion identify the actual deployed policy, not a fictional
// stored role ID or role-record version. It contains no permission allow list.
type StaticRoleDescriptor struct {
	TenantID       identity.TenantID
	OrganizationID ID
	Role           Role
	PolicyID       string
	PolicyVersion  uint64
}

// RoleDirectoryEntry is an immutable closed variant. Read it through Kind and
// Static/Dynamic; dynamic statement slices are cloned at every ownership edge.
// The zero entry is invalid and grants no authority.
type RoleDirectoryEntry struct {
	kind    RoleDirectoryKind
	static  StaticRoleDescriptor
	dynamic DynamicRole
}

func (e RoleDirectoryEntry) Kind() RoleDirectoryKind { return e.kind }
func (e RoleDirectoryEntry) Static() (StaticRoleDescriptor, bool) {
	if e.kind != RoleDirectoryStatic {
		return StaticRoleDescriptor{}, false
	}
	return e.static, true
}
func (e RoleDirectoryEntry) Dynamic() (DynamicRole, bool) {
	if e.kind != RoleDirectoryDynamic {
		return DynamicRole{}, false
	}
	role := e.dynamic
	role.Statements = slices.Clone(role.Statements)
	return role, true
}

// MarshalJSON retains the explicit variant without creating statement IDs or
// changing embedded permission/resource/effect statements into scalar grants.
func (e RoleDirectoryEntry) MarshalJSON() ([]byte, error) {
	switch e.kind {
	case RoleDirectoryStatic:
		return json.Marshal(struct {
			Kind   string               `json:"kind"`
			Static StaticRoleDescriptor `json:"static"`
		}{"static", e.static})
	case RoleDirectoryDynamic:
		role, _ := e.Dynamic()
		return json.Marshal(struct {
			Kind    string      `json:"kind"`
			Dynamic DynamicRole `json:"dynamic"`
		}{"dynamic", role})
	default:
		return nil, ErrInvalidInput
	}
}

// RoleDirectoryCursor is a non-authorizing kind-tagged locator of at most512 bytes.
// Return it unchanged; it is not a raw role ID, permission or snapshot lease.
type RoleDirectoryCursor string

// RoleDirectoryRequest selects manager-only role.list with current session and
// policy admission. Limit is 1..200; at most 3 static plus 100 dynamic roles can
// exist in the unchanged native bounded profile. No subject/binding is selected.
type RoleDirectoryRequest struct {
	Authentication Authentication
	OrganizationID ID
	Cursor         RoleDirectoryCursor
	Limit          uint32
	CorrelationID  string
}

// RoleDirectoryPage owns role snapshots and actual policy/organization epochs.
// These fields describe provenance, not permission to skip CheckPermission.
type RoleDirectoryPage struct {
	Roles               []RoleDirectoryEntry
	OrganizationVersion uint64
	PolicyID            string
	PolicyVersion       uint64
	NextCursor          RoleDirectoryCursor
}

// RoleDirectoryQuery is trusted current-primary input after real admission.
// Dynamic is selected only from the core's immutable deployed configuration;
// static-only reads must not query an uninstalled dynamic-role history.
type RoleDirectoryQuery struct {
	TenantID       identity.TenantID
	ActorID        identity.UserID
	OrganizationID ID
	Dynamic        bool
}

// RoleDirectoryReader is an optional existing-owner projection capability.
// Retain manager/current scoped-authority checks. Return complete active dynamic
// snapshots<=100 only when selected, plus current Organization/Actor under one
// unchanged generation across rows. Honor ctx; no permission cache substitutes.
type RoleDirectoryReader interface {
	ReadRoleDirectory(context.Context, RoleDirectoryQuery) (View, error)
}

// ListRoleDirectory returns static descriptors and exact persisted role
// statements, never assignments/effective permissions or an authority grant.
func (s *Service) ListRoleDirectory(ctx context.Context, r RoleDirectoryRequest) (out RoleDirectoryPage, err error) {
	defer func() {
		if recover() != nil {
			out, err = RoleDirectoryPage{}, ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || !safeID(string(r.OrganizationID)) || !safeID(r.CorrelationID) || r.Limit < 1 || r.Limit > 200 {
		return out, ErrInvalidInput
	}
	afterKind, after, requestedScope, err := parseRoleDirectoryCursor(r.Cursor)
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
	reader, ok := s.repository.(RoleDirectoryReader)
	if !ok || nilValue(reader) {
		return out, ErrUnavailable
	}
	q := RoleDirectoryQuery{TenantID: r.Authentication.TenantID, ActorID: actor, OrganizationID: r.OrganizationID, Dynamic: s.config.DynamicRoles.Version != 0}
	read := func() (View, error) {
		v, err := reader.ReadRoleDirectory(bounded, q)
		if err != nil {
			return View{}, publicError(bounded, err)
		}
		if !validView(v, q.TenantID, q.OrganizationID, actor) || v.Actor.Role != RoleOwner && v.Actor.Role != RoleAdministrator || observed.ValidateAt(s.config.Clock.Now()) != nil {
			return View{}, ErrForbidden
		}
		if len(v.DynamicRoles) > 100 || v.NextRoleCursor != "" || !q.Dynamic && len(v.DynamicRoles) != 0 {
			return View{}, ErrUnavailable
		}
		for i, role := range v.DynamicRoles {
			if !validDynamicRole(role, q.TenantID, q.OrganizationID) || ValidateRoleStatements(s.config.DynamicRoles, role.Statements) != nil || i > 0 && v.DynamicRoles[i-1].ID >= role.ID {
				return View{}, ErrForbidden
			}
		}
		return v, nil
	}
	before, err := read()
	if err != nil {
		return out, err
	}
	if err := s.authorize(bounded, actor, q.TenantID, q.OrganizationID, before.Organization.Version, ListDynamicRoles, r.CorrelationID); err != nil {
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
	scope := s.roleDirectoryScope(fresh)
	if r.Cursor != "" && scope != requestedScope {
		return out, ErrInvalidInput
	}
	entries := make([]RoleDirectoryEntry, 0, 3+len(fresh.DynamicRoles))
	for _, role := range []Role{RoleAdministrator, RoleMember, RoleOwner} {
		entries = append(entries, RoleDirectoryEntry{kind: RoleDirectoryStatic, static: StaticRoleDescriptor{TenantID: q.TenantID, OrganizationID: q.OrganizationID, Role: role, PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion}})
	}
	for _, role := range fresh.DynamicRoles {
		role.Statements = slices.Clone(role.Statements)
		entries = append(entries, RoleDirectoryEntry{kind: RoleDirectoryDynamic, dynamic: role})
	}
	for _, entry := range entries {
		kind, key := entry.locator()
		if kind < afterKind || kind == afterKind && key <= after {
			continue
		}
		if len(out.Roles) == int(r.Limit) {
			lastKind, lastKey := out.Roles[len(out.Roles)-1].locator()
			out.NextCursor = encodeRoleDirectoryCursor(lastKind, lastKey, scope)
			break
		}
		out.Roles = append(out.Roles, entry)
	}
	if err := bounded.Err(); err != nil {
		return RoleDirectoryPage{}, err
	}
	if observed.ValidateAt(s.config.Clock.Now()) != nil {
		return RoleDirectoryPage{}, ErrForbidden
	}
	out.OrganizationVersion, out.PolicyID, out.PolicyVersion = fresh.Organization.Version, s.config.PolicyID, s.config.PolicyVersion
	return out, nil
}

func (e RoleDirectoryEntry) locator() (RoleDirectoryKind, string) {
	if e.kind == RoleDirectoryStatic {
		return e.kind, string(e.static.Role)
	}
	return e.kind, string(e.dynamic.ID)
}
