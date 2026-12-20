package postgres

import (
	"context"

	organization "github.com/faustbrian/go-organization"
)

// ListTeams reads the organization's current teams for an authorized owner or
// administrator. It preserves the native bounded exclusive-ID cursor and current
// session/membership checks without creating a command or changing session state.
func (s *OperationService) ListTeams(ctx context.Context, r organization.TeamReadRequest) (organization.View, error) {
	if s == nil || s.state == nil {
		return organization.View{}, organization.ErrInvalidInput
	}
	return s.state().source.ListTeams(ctx, r)
}
