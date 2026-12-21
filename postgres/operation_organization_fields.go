package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// CreateFields selects typed organization fields on the existing original-key
// create owner. Schema configuration must already be selected on the borrowed
// Service. Matching retries recover the exact retained result, without another
// organization ID, normalization, preparation or execution. Network must be the
// transport's trusted canonical full client address.
func (s *OperationService) CreateFields(ctx context.Context, r organization.OrganizationFieldsCreateOperationRequest, network string) (organization.StoreResult, error) {
	if s == nil || s.state == nil || ctx == nil || r.Validate() != nil {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	state := s.state()
	fields, err := state.organizationFieldsIntent(r.SchemaVersion, r.Fields)
	if err != nil {
		return organization.StoreResult{}, err
	}
	fields = append([]identity.FeatureField{text("name", r.Name), text("slug", r.Slug)}, fields...)
	return state.keyedOrganizationFields(ctx, r.Authentication, organization.Create, r.IdempotencyKey, fields, network, func(ctx context.Context, service *Service, id identity.CommandID) (organization.Command, error) {
		org, err := state.config.NewOrganizationID(ctx)
		if err != nil {
			return organization.Command{}, operationError(ctx, err)
		}
		return service.organizationFields.PrepareCreate(ctx, organization.OrganizationFieldsCreateRequest{CreateRequest: organization.CreateRequest{Authentication: r.Authentication, CommandID: id, ID: org, Name: r.Name, Slug: r.Slug, CorrelationID: r.CorrelationID}, SchemaVersion: r.SchemaVersion, Fields: r.Fields})
	})
}

// UpdateFields selects typed replacements at the original expected organization
// version. Omitted values survive and actual field-only changes are permitted.
// Matching keys disclose only the retained original outcome under current
// authority; changed typed input conflicts before fresh command preparation.
func (s *OperationService) UpdateFields(ctx context.Context, r organization.OrganizationFieldsUpdateOperationRequest, network string) (organization.StoreResult, error) {
	if s == nil || s.state == nil || ctx == nil || r.Validate() != nil {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	state := s.state()
	fields, err := state.organizationFieldsIntent(r.SchemaVersion, r.Fields)
	if err != nil {
		return organization.StoreResult{}, err
	}
	fields = append([]identity.FeatureField{text("id", string(r.OrganizationID)), number("version", r.OrganizationVersion), text("name", r.Name), text("slug", r.Slug)}, fields...)
	return state.keyedOrganizationFields(ctx, r.Authentication, organization.Update, r.IdempotencyKey, fields, network, func(ctx context.Context, service *Service, id identity.CommandID) (organization.Command, error) {
		return service.organizationFields.PrepareUpdate(ctx, organization.OrganizationFieldsUpdateRequest{UpdateRequest: organization.UpdateRequest{Authentication: r.Authentication, CommandID: id, OrganizationID: r.OrganizationID, OrganizationVersion: r.OrganizationVersion, Name: r.Name, Slug: r.Slug, CorrelationID: r.CorrelationID}, SchemaVersion: r.SchemaVersion, Fields: r.Fields})
	})
}

// GetOrganizationFields separately selects the existing current-authority field
// view. Mutation results remain their original StoreResult, never a later view.
// Legacy Get retains its original projection and optional-storage independence.
func (s *OperationService) GetOrganizationFields(ctx context.Context, r organization.ReadRequest) (organization.OrganizationFieldsView, error) {
	if s == nil || s.state == nil {
		return organization.OrganizationFieldsView{}, organization.ErrInvalidInput
	}
	return s.state().source.GetOrganizationFields(ctx, r)
}

func (s *operationServiceState) organizationFieldsIntent(version uint32, values []identity.AttributeUpdate) ([]identity.FeatureField, error) {
	if s.source.organizationFields == nil {
		return nil, organization.ErrInvalidInput
	}
	profile := s.source.organizationFields.Profile()
	if version != profile.SchemaVersion {
		return nil, organization.ErrInvalidInput
	}
	// Admission binds supplied intent before normalization/defaults. The same
	// selected schema and scalar framing then flow through the existing native
	// preparation owner; no callback or fresh preparation runs on a keyed retry.
	return (organization.OrganizationFieldsInput{Profile: profile, Values: values}).FeatureFields()
}

func (s *operationServiceState) keyedOrganizationFields(ctx context.Context, auth organization.Authentication, op organization.Operation, key identity.IdempotencyKey, fields []identity.FeatureField, network string, prepare func(context.Context, *Service, identity.CommandID) (organization.Command, error)) (organization.StoreResult, error) {
	p := &operationInvocation{state: s, op: op, organizationFields: true, prepare: prepare}
	return s.keyedForPrincipal(ctx, auth.TenantID, key, fields, network, p,
		func(ctx context.Context) (identity.UserID, error) { return s.actor(ctx, auth) },
		func(ctx context.Context, service *Service, binding identity.CommandBinding) (organization.StoreResult, error) {
			return service.Recover(ctx, auth, Recovery{Binding: binding})
		})
}
