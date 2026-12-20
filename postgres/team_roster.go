package postgres

import (
	"context"

	organization "github.com/faustbrian/go-organization"
)

var _ organization.TeamRosterReader = (*Repository)(nil)

// ReadTeamRoster is the selected trusted roster projection through the original
// primary organization/team/current-authority owner, not authentication itself.
func (r *Repository) ReadTeamRoster(ctx context.Context, q organization.TeamRosterQuery) (organization.View, error) {
	if q.Limit < 1 || q.Limit > 200 {
		return organization.View{}, organization.ErrInvalidInput
	}
	return r.read(ctx, organization.Query{Operation: organization.ListTeamMembers, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, TeamID: q.TeamID, TeamCursor: string(q.After), Limit: q.Limit}, 200)
}

// ListTeamRoster selects the core's scoped 200-row profile; legacy raw team reads
// remain separate and retain their original bounds and current native authority.
func (s *Service) ListTeamRoster(ctx context.Context, r organization.TeamRosterRequest) (organization.TeamRosterPage, error) {
	if s == nil || s.core == nil {
		return organization.TeamRosterPage{}, organization.ErrInvalidInput
	}
	return s.core.ListTeamRoster(ctx, r)
}

// ListTeamRoster delegates a current read without preparing or replaying a command.
func (s *OperationService) ListTeamRoster(ctx context.Context, r organization.TeamRosterRequest) (organization.TeamRosterPage, error) {
	if s == nil || s.state == nil {
		return organization.TeamRosterPage{}, organization.ErrInvalidInput
	}
	return s.state().source.ListTeamRoster(ctx, r)
}
