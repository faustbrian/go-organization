package postgres

import (
	"context"

	organization "github.com/faustbrian/go-organization"
)

var _ organization.MyTeamDirectoryReader = (*Repository)(nil)

// ReadMyTeamDirectory selects the original primary current-member/own-binding
// team.list-mine owner. Static management roles do not bypass own bindings;
// this trusted projection grants no authentication itself.
func (r *Repository) ReadMyTeamDirectory(ctx context.Context, q organization.MyTeamDirectoryQuery) (organization.View, error) {
	if q.Limit < 1 || q.Limit > 200 {
		return organization.View{}, organization.ErrInvalidInput
	}
	return r.read(ctx, organization.Query{Operation: organization.ListMyTeams, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, TeamCursor: string(q.After), Limit: q.Limit}, 200)
}

// ListMyTeamDirectory selects scoped200 paging without changing raw ListMyTeams.
func (s *Service) ListMyTeamDirectory(ctx context.Context, r organization.MyTeamDirectoryRequest) (organization.MyTeamDirectoryPage, error) {
	if s == nil || s.core == nil {
		return organization.MyTeamDirectoryPage{}, organization.ErrInvalidInput
	}
	return s.core.ListMyTeamDirectory(ctx, r)
}

// ListMyTeamDirectory delegates a current read without preparing/replaying a command.
func (s *OperationService) ListMyTeamDirectory(ctx context.Context, r organization.MyTeamDirectoryRequest) (organization.MyTeamDirectoryPage, error) {
	if s == nil || s.state == nil {
		return organization.MyTeamDirectoryPage{}, organization.ErrInvalidInput
	}
	return s.state().source.ListMyTeamDirectory(ctx, r)
}
