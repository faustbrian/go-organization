package organization

import (
	"context"
	"slices"

	"github.com/faustbrian/go-identity/session"
)

// ActiveRoleGet admits only the current authenticated session's role display.
const ActiveRoleGet Operation = "identity.organization.member.active-role-get"

// ActiveRoleSummary is a non-authorizing current-member display, not a permission
// decision or reusable lease. StaticRole identifies the actual static role and
// opaque deployed policy; it does not enumerate static policy grants.
// DynamicRoles preserves each effective custom role's ID/version and exact
// resource/Allow-or-Deny statements. It does not claim binding-source provenance.
// At most 32 identities (one static plus custom roles) and 128 total custom
// statements are returned. Overflow fails closed without truncation.
// Returned slices belong to the caller; synchronize their mutation as needed.
// Unselected sessions have Selected false and zero role/epoch fields.
type ActiveRoleSummary struct {
	SessionID                  string
	SessionVersion             uint64
	Selected                   bool
	StaticRole                 StaticRoleDescriptor
	DynamicRoles               []DynamicRole
	OrganizationVersion        uint64
	MemberVersion              uint64
	MemberAuthorizationVersion uint64
	DynamicPolicyVersion       uint64
	TeamBindingsVersion        uint64
}

// GetActiveRole returns only the selected session's current member display.
// It requires the opt-in active-organization profile and its own exact policy
// action, then revalidates session selection, membership and organization epochs
// after resolving roles through the existing own-member permission projection.
// No organization, subject, session or permission-query override is accepted.
// CheckPermission remains authoritative for every actual permission decision.
func (s *Service) GetActiveRole(ctx context.Context, r ActiveOrganizationReadRequest) (out ActiveRoleSummary, err error) {
	defer func() {
		if recover() != nil {
			out, err = ActiveRoleSummary{}, ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || !validOperationAuthentication(r.Authentication, r.CorrelationID) {
		return out, ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	observed, spec, err := s.authenticateActive(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	vector, _ := spec.Authority.Bindings()
	var before View
	if vector.Organization.Present {
		org := ID(vector.ActiveOrganizationID)
		before, err = s.repository.Read(bounded, Query{Operation: Get, TenantID: spec.TenantID, ActorID: spec.UserID, OrganizationID: org})
		if err != nil {
			return out, publicError(bounded, err)
		}
		key, keyErr := OrganizationSessionScope(spec.TenantID, org)
		if keyErr != nil || !validView(before, spec.TenantID, org, spec.UserID) || vector.Organization.Binding != (session.AuthorityBinding{ScopeKey: key, Version: before.Organization.Version}) {
			return out, ErrForbidden
		}
	}
	if err = s.authorize(bounded, spec.UserID, spec.TenantID, before.Organization.ID, before.Organization.Version, ActiveRoleGet, r.CorrelationID); err != nil {
		return out, err
	}
	var roles []DynamicRole
	if vector.Organization.Present {
		if s.config.DynamicRoles.Version != 0 {
			// CheckPermission is the existing actor-only storage projection, not
			// this read's admission action. It retains direct/team/provider owners.
			q := Query{Operation: CheckPermission, TenantID: spec.TenantID, ActorID: spec.UserID, OrganizationID: before.Organization.ID, Limit: uint32(s.config.DynamicRoles.MaximumRoles), IncludeTeamRoles: s.config.DynamicRoles.TeamBindingsVersion == 1}
			resolved, readErr := s.repository.Read(bounded, q)
			if readErr != nil {
				return out, publicError(bounded, readErr)
			}
			if resolved.Organization != before.Organization || resolved.Actor != before.Actor || resolved.NextRoleCursor != "" {
				return out, ErrForbidden
			}
			roles, err = s.copyActiveRoleDisplay(resolved.DynamicRoles, q)
			if err != nil {
				return out, err
			}
		}
		// Role rows can span primary statements. The aggregate epoch and exact
		// member must remain unchanged after the complete role projection.
		fresh, readErr := s.repository.Read(bounded, Query{Operation: Get, TenantID: spec.TenantID, ActorID: spec.UserID, OrganizationID: before.Organization.ID})
		if readErr != nil {
			return out, publicError(bounded, readErr)
		}
		if fresh.Organization != before.Organization || fresh.Actor != before.Actor {
			return out, ErrForbidden
		}
	}
	_, current, err := s.authenticateActive(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	if !sameActiveRoleSession(spec, current) || observed.ValidateAt(s.config.Clock.Now()) != nil {
		return out, ErrForbidden
	}
	if err = bounded.Err(); err != nil {
		return out, err
	}
	out = ActiveRoleSummary{SessionID: spec.SessionID, SessionVersion: spec.Version, Selected: vector.Organization.Present}
	if !out.Selected {
		return out, nil
	}
	out.StaticRole = StaticRoleDescriptor{TenantID: spec.TenantID, OrganizationID: before.Organization.ID, Role: before.Actor.Role, PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion}
	out.DynamicRoles = roles
	out.OrganizationVersion = before.Organization.Version
	out.MemberVersion = before.Actor.Version
	out.MemberAuthorizationVersion = before.Actor.AuthorizationVersion
	out.DynamicPolicyVersion = s.config.DynamicRoles.Version
	out.TeamBindingsVersion = s.config.DynamicRoles.TeamBindingsVersion
	return out, nil
}

func sameActiveRoleSession(original, current session.SessionSpec) bool {
	originalAuthority, originalErr := original.Authority.Bindings()
	currentAuthority, currentErr := current.Authority.Bindings()
	// Native owners reconstruct authority custody independently; identity of
	// its private container is not identity of the complete bound authority.
	original.Authority, current.Authority = session.AuthoritySnapshot{}, session.AuthoritySnapshot{}
	return originalErr == nil && currentErr == nil && originalAuthority == currentAuthority && original == current
}

func (s *Service) copyActiveRoleDisplay(roles []DynamicRole, q Query) ([]DynamicRole, error) {
	// The active-role catalog's 32 identities and 128 permissions are display
	// bounds. Count one static identity and every resource/effect statement,
	// including explicit denies; never flatten or silently truncate them.
	if len(roles) > 31 || len(roles) > int(s.config.DynamicRoles.MaximumRoles) {
		return nil, ErrForbidden
	}
	statements := 0
	result := make([]DynamicRole, len(roles))
	for i, role := range roles {
		if !validDynamicRole(role, q.TenantID, q.OrganizationID) || ValidateRoleStatements(s.config.DynamicRoles, role.Statements) != nil || i > 0 && roles[i-1].ID >= role.ID {
			return nil, ErrForbidden
		}
		statements += len(role.Statements)
		if statements > 128 {
			return nil, ErrForbidden
		}
		role.Statements = slices.Clone(role.Statements)
		result[i] = role
	}
	return result, nil
}
