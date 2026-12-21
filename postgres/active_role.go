package postgres

import (
	"context"

	organization "github.com/faustbrian/go-organization"
)

// GetActiveRole reads the exact selected member's non-authorizing role display.
// Existing native session, selection and role owners remain authoritative;
// neither this delegate nor the returned snapshots grant permission.
func (s *Service) GetActiveRole(ctx context.Context, r organization.ActiveOrganizationReadRequest) (organization.ActiveRoleSummary, error) {
	if s == nil || s.core == nil || s.participant == nil || ctx == nil {
		return organization.ActiveRoleSummary{}, organization.ErrInvalidInput
	}
	if s.participant.selection == nil {
		return organization.ActiveRoleSummary{}, organization.ErrForbidden
	}
	return s.core.GetActiveRole(ctx, r)
}

// GetActiveRole delegates a current display read without preparing or replaying
// a command. Actual authorization still requires the existing permission check.
func (s *OperationService) GetActiveRole(ctx context.Context, r organization.ActiveOrganizationReadRequest) (organization.ActiveRoleSummary, error) {
	if s == nil || s.state == nil {
		return organization.ActiveRoleSummary{}, organization.ErrInvalidInput
	}
	return s.state().source.GetActiveRole(ctx, r)
}
