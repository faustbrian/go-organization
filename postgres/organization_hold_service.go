package postgres

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

type OrganizationHoldOperationRequest struct {
	Authentication        organization.Authentication
	IdempotencyKey        identity.IdempotencyKey
	Expected              organization.OrganizationHoldRecord
	Change                organization.OrganizationHoldChange
	Reason, CorrelationID string
}

// OrganizationHoldService is the explicitly configured original organization's
// internal hold owner, not a general owner/admin API or HTTP transport. It
// borrows the existing operation coordinator/pool and exact legal-hold policy.
type OrganizationHoldService struct {
	operations *operationServiceState
	preparer   *organization.OrganizationHoldPreparer
	config     organization.OrganizationHoldConfig
}

func NewOrganizationHoldService(source *OperationService, c organization.OrganizationHoldConfig) (*OrganizationHoldService, error) {
	if source == nil || source.state == nil {
		return nil, organization.ErrInvalidInput
	}
	state := source.state()
	if state == nil || state.source == nil || state.source.participant == nil || state.source.participant.config.Lifecycle.Version != 1 {
		return nil, organization.ErrInvalidInput
	}
	preparer, err := organization.NewOrganizationHoldPreparer(state.source.core, state.source.participant.repository, c)
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	return &OrganizationHoldService{operations: state, preparer: preparer, config: c}, nil
}

func (s *OrganizationHoldService) Get(ctx context.Context, r organization.OrganizationHoldReadRequest) (organization.OrganizationHoldObservation, error) {
	if ctx == nil || s == nil || s.preparer == nil {
		return organization.OrganizationHoldObservation{}, organization.ErrInvalidInput
	}
	return s.preparer.Get(ctx, r)
}

func (s *OrganizationHoldService) Change(ctx context.Context, r OrganizationHoldOperationRequest, network string) (organization.StoreResult, error) {
	if ctx == nil || s == nil || s.operations == nil || r.Expected.Validate() != nil || !operationNetwork(network) {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	profile := s.config.Profile
	if r.Expected.TenantID != profile.TenantID || r.Authentication.TenantID != profile.TenantID {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	if r.Change < organization.OrganizationHoldInitializeUnheld || r.Change > organization.OrganizationHoldRelease || !validLifecycleCode(r.Reason) || !scope(r.CorrelationID) {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	hold := &organizationHoldInvocation{owner: s}
	p := &operationInvocation{state: s.operations, op: organization.Update, organizationHold: hold}
	p.prepareNative = func(ctx context.Context, service *Service, id identity.CommandID) (PreparedCommand, error) {
		return hold.prepare(ctx, service, organization.OrganizationHoldRequest{Authentication: r.Authentication, CommandID: id, Expected: r.Expected, Change: r.Change, Reason: r.Reason, CorrelationID: r.CorrelationID}, network)
	}
	fields := []identity.FeatureField{text("id", string(r.Expected.OrganizationID)), number("version", r.Expected.OrganizationVersion), number("hold-version", r.Expected.Version), number("hold-state", uint64(r.Expected.State)), number("hold-change", uint64(r.Change)), text("hold-reason", r.Reason), text("hold-authority", profile.AuthorityID), text("hold-actor", string(profile.ActorID)), number("hold-profile", profile.Version), number("hold-policy", profile.PolicyVersion)}
	result, err := s.operations.keyedForPrincipal(ctx, r.Authentication.TenantID, r.IdempotencyKey, fields, network, p,
		func(ctx context.Context) (identity.UserID, error) {
			current, err := s.Get(ctx, organization.OrganizationHoldReadRequest{Authentication: r.Authentication, OrganizationID: r.Expected.OrganizationID, CorrelationID: r.CorrelationID})
			return current.Actor.UserID, err
		},
		func(ctx context.Context, service *Service, binding identity.CommandBinding) (organization.StoreResult, error) {
			return service.Recover(ctx, r.Authentication, Recovery{Binding: binding})
		})
	return result, operationError(ctx, err)
}

// Invocation-local original intent is not reconstructible from feature fields.
// Only this private clone, prepared under the configured root policy owner,
// can execute its exact opaque command. Replay clones remain query-only.
type organizationHoldInvocation struct {
	owner   *OrganizationHoldService
	input   *organization.OrganizationHoldInput
	command identity.Command
}

type organizationHoldRecovery struct {
	owner          *OrganizationHoldService
	authentication organization.Authentication
	observation    organization.OrganizationHoldObservation
}

func (r *organizationHoldRecovery) check(ctx context.Context, correlation string) error {
	current, err := r.owner.Get(ctx, organization.OrganizationHoldReadRequest{Authentication: r.authentication, OrganizationID: r.observation.Record.OrganizationID, CorrelationID: correlation})
	if err != nil {
		return err
	}
	if current != r.observation {
		return organization.ErrForbidden
	}
	return nil
}

func (h *organizationHoldInvocation) prepare(ctx context.Context, service *Service, r organization.OrganizationHoldRequest, network string) (PreparedCommand, error) {
	prepared, err := h.owner.preparer.Prepare(ctx, r)
	if err != nil {
		return PreparedCommand{}, err
	}
	in, err := prepared.Input()
	if err != nil || in.Profile != h.owner.config.Profile {
		return PreparedCommand{}, organization.ErrForbidden
	}
	fields, err := sessionpg.OriginalSessionFields(in.Session.Session)
	if err != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	fields = append(fields, text("id", string(in.Before.OrganizationID)), number("version", in.Before.OrganizationVersion), number("hold-version", in.Before.Version), number("hold-state", uint64(in.Before.State)), number("hold-next-version", in.After.Version), number("hold-next-state", uint64(in.After.State)), number("hold-change", uint64(in.Change)), text("hold-reason", in.Reason), text("hold-authority", in.Profile.AuthorityID), number("hold-profile", in.Profile.Version), number("hold-policy", in.Profile.PolicyVersion), text("hold-until", in.ValidUntil.UTC().Format(time.RFC3339Nano)), number("actor-version", in.Actor.Version), number("actor-authorization", in.Actor.AuthorizationVersion), text("lifecycle-state", string(in.Lifecycle)))
	native, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: in.Binding, Operation: organization.OrganizationHoldOperation(), Fields: fields}, in.Authentication.Bearer)
	if err != nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	var at time.Time
	if err = service.participant.repository.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return PreparedCommand{}, storageError(ctx, err)
	}
	native, counters, err := service.config.Risk.PrepareCommandCounters(native, risk.Subject{Actor: string(in.Binding.ActorID), Resource: in.Binding.RecordID, Network: network}, at.UTC())
	if err != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	h.input, h.command = &in, native
	plan, err := service.plan(native, counters, at.UTC())
	if err != nil {
		return PreparedCommand{}, err
	}
	return PreparedCommand{state: &preparedState{owner: service, native: native, plan: plan, binding: in.Binding}}, nil
}

func (p *Contributor) decodeOrganizationHold(command identity.Command, spec identity.FeatureCommandSpec) (nativeCommand, error) {
	h := p.organizationHold
	if h == nil || h.owner == nil || h.input == nil || h.command != command {
		return nativeCommand{}, organization.ErrForbidden
	}
	in := h.input
	next, err := in.Before.Next(in.Change)
	if err != nil || next != in.After || in.Profile != h.owner.config.Profile || in.Profile.TenantID != in.Binding.TenantID || in.Profile.ActorID != in.Binding.UserID || in.Binding.ActorID != identity.ActorID(in.Profile.ActorID) || in.Binding != spec.Binding || spec.Operation != organization.OrganizationHoldOperation() || in.Binding.PolicyID != p.config.PolicyID || in.Binding.PolicyVersion != p.config.PolicyVersion || in.Actor.Role != organization.RoleOwner || !in.Actor.Active || in.Before.OrganizationVersion != in.Organization.Version {
		return nativeCommand{}, organization.ErrForbidden
	}
	return nativeCommand{spec: spec, operation: organization.Update, org: in.Organization, actor: in.Actor, original: in.Session.Session, until: in.ValidUntil, hold: in}, nil
}

func organizationHoldBinding(b identity.CommandBinding) bool {
	return b.OperationID == string(organization.Update) && b.SchemaID == organization.OrganizationHoldOperation().SchemaID && b.SchemaVersion == 1
}

func (OrganizationHoldService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.OrganizationHoldService(redacted)"))
}
func (OrganizationHoldService) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (OrganizationHoldService) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
