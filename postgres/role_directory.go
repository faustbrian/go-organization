package postgres

import (
	"context"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	organization "github.com/faustbrian/go-organization"
)

var _ organization.RoleDirectoryReader = (*Repository)(nil)

// ReadRoleDirectory reuses the original primary metadata and role.list owner.
// The selected trusted query cannot request a target, binding or team visibility
// bypass. The bounded complete snapshot is never a permission grant or cache.
func (r *Repository) ReadRoleDirectory(ctx context.Context, q organization.RoleDirectoryQuery) (organization.View, error) {
	if r == nil || r.pool == nil || ctx == nil {
		return organization.View{}, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	query := organization.Query{Operation: organization.Get, TenantID: q.TenantID, OrganizationID: q.OrganizationID, ActorID: q.ActorID}
	if q.Dynamic {
		query.Operation, query.Limit = organization.ListDynamicRoles, 100
	}
	view, err := r.Read(bounded, query)
	if err != nil {
		return organization.View{}, err
	}
	if view.NextRoleCursor != "" || len(view.DynamicRoles) > 100 {
		return organization.View{}, organization.ErrUnavailable
	}

	// Static-only deployments need no custom-role table/history, but retain the
	// identical current scoped-authority and manager boundary as role.list.
	query.Operation = organization.ListDynamicRoles
	if !q.Dynamic {
		if err := r.requireCurrentRoleAuthority(bounded, query, view); err != nil {
			return organization.View{}, err
		}
	}

	currentQuery := query
	currentQuery.Operation, currentQuery.Limit = organization.Get, 0
	current, err := r.Read(bounded, currentQuery)
	if err != nil {
		return organization.View{}, err
	}
	if err := r.requireCurrentRoleAuthority(bounded, query, current); err != nil {
		return organization.View{}, err
	}
	if current.Organization != view.Organization || current.Actor != view.Actor {
		return organization.View{}, organization.ErrForbidden
	}
	if err := bounded.Err(); err != nil {
		return organization.View{}, err
	}
	return view, nil
}

// requireCurrentRoleAuthority is the unchanged shared boundary extracted from
// readDynamicRoles. Permission decisions keep their original nonmanager path;
// static and dynamic directory reads both require current management authority.
func (r *Repository) requireCurrentRoleAuthority(ctx context.Context, q organization.Query, v organization.View) error {
	scope, err := OrganizationAuthorityScope(q.TenantID, q.OrganizationID, q.ActorID)
	if err != nil {
		return err
	}
	store, err := authority.NewAuthorityStore(r.pool.Raw(), r.maximum)
	if err != nil {
		return organization.ErrUnavailable
	}
	current, err := store.Get(ctx, scope)
	if err != nil {
		return publicTeamAuthorityError(err)
	}
	if current.Version != v.Actor.AuthorizationVersion {
		return organization.ErrForbidden
	}
	if q.Operation != organization.CheckPermission && v.Actor.Role != organization.RoleOwner && v.Actor.Role != organization.RoleAdministrator {
		return organization.ErrForbidden
	}
	return nil
}

// ListRoleDirectory reads scoped role provenance, never permission decisions.
func (s *Service) ListRoleDirectory(ctx context.Context, r organization.RoleDirectoryRequest) (organization.RoleDirectoryPage, error) {
	if s == nil || s.core == nil {
		return organization.RoleDirectoryPage{}, organization.ErrInvalidInput
	}
	return s.core.ListRoleDirectory(ctx, r)
}

// ListRoleDirectory delegates a read without preparing or replaying a command.
func (s *OperationService) ListRoleDirectory(ctx context.Context, r organization.RoleDirectoryRequest) (organization.RoleDirectoryPage, error) {
	if s == nil || s.state == nil {
		return organization.RoleDirectoryPage{}, organization.ErrInvalidInput
	}
	return s.state().source.ListRoleDirectory(ctx, r)
}
