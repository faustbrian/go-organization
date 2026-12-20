package postgres

import (
	"context"

	organization "github.com/faustbrian/go-organization"
)

var _ organization.TeamDirectoryReader = (*Repository)(nil)

// ReadTeamDirectory selects the original primary manager/current-membership
// team.list owner. This trusted projection grants no authentication itself.
func (r *Repository) ReadTeamDirectory(ctx context.Context, q organization.TeamDirectoryQuery) (organization.View, error) {
	if q.Limit < 1 || q.Limit > 200 {
		return organization.View{}, organization.ErrInvalidInput
	}
	return r.read(ctx, organization.Query{Operation: organization.ListTeams, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, TeamCursor: string(q.After), Limit: q.Limit}, 200)
}

// ListTeamDirectory selects scoped200 paging without changing raw ListTeams.
func (s *Service) ListTeamDirectory(ctx context.Context, r organization.TeamDirectoryRequest) (organization.TeamDirectoryPage, error) {
	if s == nil || s.core == nil {
		return organization.TeamDirectoryPage{}, organization.ErrInvalidInput
	}
	return s.core.ListTeamDirectory(ctx, r)
}

// ListTeamDirectory delegates a current read without preparing/replaying a command.
func (s *OperationService) ListTeamDirectory(ctx context.Context, r organization.TeamDirectoryRequest) (organization.TeamDirectoryPage, error) {
	if s == nil || s.state == nil {
		return organization.TeamDirectoryPage{}, organization.ErrInvalidInput
	}
	return s.state().source.ListTeamDirectory(ctx, r)
}
