package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// CreateTeamFields selects the existing original-key team-create owner.
// Matching retries recover the original receipt, not a later fields view.
// Network must be the transport's trusted canonical full client address.
func (s *OperationService) CreateTeamFields(ctx context.Context, r organization.TeamFieldsCreateOperationRequest, network string) (organization.StoreResult, error) {
	if s == nil || s.state == nil || ctx == nil || r.Validate() != nil {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	state := s.state()
	fields, err := state.teamFieldsIntent(r.SchemaVersion, r.Fields)
	if err != nil {
		return organization.StoreResult{}, err
	}
	fields = append([]identity.FeatureField{text("id", string(r.OrganizationID)), text("team-id", string(r.TeamID)), number("version", r.OrganizationVersion), text("name", r.Name)}, fields...)
	return state.keyedTeamFields(ctx, r.Authentication, organization.CreateTeam, r.IdempotencyKey, fields, network, func(ctx context.Context, service *Service, id identity.CommandID) (organization.Command, error) {
		return service.teamFields.PrepareCreate(ctx, organization.TeamFieldsCreateRequest{CreateTeamRequest: organization.CreateTeamRequest{Authentication: r.Authentication, CommandID: id, OrganizationID: r.OrganizationID, TeamID: r.TeamID, OrganizationVersion: r.OrganizationVersion, Name: r.Name, CorrelationID: r.CorrelationID}, SchemaVersion: r.SchemaVersion, Fields: r.Fields})
	})
}

// UpdateTeamFields binds exact organization/team epochs and supplied scalar
// intent before normalization. Omitted values survive a real field-only change.
func (s *OperationService) UpdateTeamFields(ctx context.Context, r organization.TeamFieldsUpdateOperationRequest, network string) (organization.StoreResult, error) {
	if s == nil || s.state == nil || ctx == nil || r.Validate() != nil {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	state := s.state()
	fields, err := state.teamFieldsIntent(r.SchemaVersion, r.Fields)
	if err != nil {
		return organization.StoreResult{}, err
	}
	fields = append([]identity.FeatureField{text("id", string(r.OrganizationID)), text("team-id", string(r.TeamID)), number("version", r.OrganizationVersion), number("team-version", r.TeamVersion), text("name", r.Name)}, fields...)
	return state.keyedTeamFields(ctx, r.Authentication, organization.UpdateTeam, r.IdempotencyKey, fields, network, func(ctx context.Context, service *Service, id identity.CommandID) (organization.Command, error) {
		return service.teamFields.PrepareUpdate(ctx, organization.TeamFieldsUpdateRequest{UpdateTeamRequest: organization.UpdateTeamRequest{Authentication: r.Authentication, CommandID: id, OrganizationID: r.OrganizationID, TeamID: r.TeamID, OrganizationVersion: r.OrganizationVersion, TeamVersion: r.TeamVersion, Name: r.Name, CorrelationID: r.CorrelationID}, SchemaVersion: r.SchemaVersion, Fields: r.Fields})
	})
}

// GetTeamFields delegates the separate current manager-authorized projection.
// Raw GetTeam and mutation StoreResults retain their original wire contract.
func (s *OperationService) GetTeamFields(ctx context.Context, r organization.TeamReadRequest) (organization.TeamFieldsView, error) {
	if s == nil || s.state == nil {
		return organization.TeamFieldsView{}, organization.ErrInvalidInput
	}
	return s.state().source.GetTeamFields(ctx, r)
}

func (s *operationServiceState) teamFieldsIntent(version uint32, values []identity.AttributeUpdate) ([]identity.FeatureField, error) {
	if s.source.teamFields == nil {
		return nil, organization.ErrInvalidInput
	}
	profile := s.source.teamFields.Profile()
	if version != profile.SchemaVersion {
		return nil, organization.ErrInvalidInput
	}
	return (organization.TeamFieldsInput{Profile: profile, Values: values}).FeatureFields()
}

func (s *operationServiceState) keyedTeamFields(ctx context.Context, auth organization.Authentication, op organization.Operation, key identity.IdempotencyKey, fields []identity.FeatureField, network string, prepare func(context.Context, *Service, identity.CommandID) (organization.Command, error)) (organization.StoreResult, error) {
	p := &operationInvocation{state: s, op: op, teamFields: true, prepare: prepare}
	return s.keyedForPrincipal(ctx, auth.TenantID, key, fields, network, p,
		func(ctx context.Context) (identity.UserID, error) { return s.actor(ctx, auth) },
		func(ctx context.Context, service *Service, binding identity.CommandBinding) (organization.StoreResult, error) {
			return service.Recover(ctx, auth, Recovery{Binding: binding})
		})
}
