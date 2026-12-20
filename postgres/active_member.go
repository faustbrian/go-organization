package postgres

import (
	"context"
	organization "github.com/faustbrian/go-organization"
)

// GetActiveMember reads the authenticated session's selected membership using
// current native session/membership authority and member.active-get policy.
func (s *Service) GetActiveMember(ctx context.Context, r organization.ActiveOrganizationReadRequest) (organization.ActiveMemberView, error) {
	if s == nil || s.core == nil || s.participant == nil || ctx == nil {
		return organization.ActiveMemberView{}, organization.ErrInvalidInput
	}
	if s.participant.selection == nil {
		return organization.ActiveMemberView{}, organization.ErrForbidden
	}
	return s.core.GetActiveMember(ctx, r)
}

// GetActiveMember delegates a read, without creating or replaying a command.
func (s *OperationService) GetActiveMember(ctx context.Context, r organization.ActiveOrganizationReadRequest) (organization.ActiveMemberView, error) {
	if s == nil || s.state == nil {
		return organization.ActiveMemberView{}, organization.ErrInvalidInput
	}
	return s.state().source.GetActiveMember(ctx, r)
}
