package postgres

import (
	"context"
	"errors"
	"math"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// SSODomainEvidenceOperationRequest binds an original key to one initial native
// SSO generation and exact Organization claim/aggregate snapshot. Authentication
// and network come from trusted transport. No command ID, observation, proof or
// capability is accepted from the request. This profile does not renew or rotate.
type SSODomainEvidenceOperationRequest struct {
	ProviderID                                 string
	ProviderVersion                            uint64
	Authentication                             organization.Authentication
	OrganizationID, ClaimID                    organization.ID
	Domain                                     string
	OwnershipVersion, ClaimVersion, Generation uint64
	Key                                        identity.IdempotencyKey
}

func (r SSODomainEvidenceOperationRequest) valid() bool {
	domain, err := organization.CanonicalDomain(r.Domain)
	return err == nil && domain == r.Domain && scope(string(r.Authentication.TenantID)) && scope(string(r.OrganizationID)) && scope(string(r.ClaimID)) && scope(r.ProviderID) && r.ProviderVersion > 0 && r.ProviderVersion < math.MaxUint64 && r.OwnershipVersion > 0 && r.OwnershipVersion < math.MaxUint64 && r.ClaimVersion == 1 && r.Generation == 1 && r.Key != (identity.IdempotencyKey{})
}

// ApplySSODomainEvidence selects the existing prepared-request-key machinery
// for the exact native SSO proof profile. Only a missing-key candidate performs
// one bounded observation outside SQL locks. Matching historical keys recover
// the original command and never reobserve, execute fresh authority or renew its
// expiry. The sole existing command Work consumes the original capability and
// writes Organization's proof atomically. source/key are deployment-selected
// native dependencies, never HTTP fields; they must outlive the invocation.
func (s *OperationService) ApplySSODomainEvidence(ctx context.Context, r SSODomainEvidenceOperationRequest, network string, source SSODomainEvidenceSource, observationKey [32]byte) (organization.DomainEvidenceResult, error) {
	var out organization.DomainEvidenceResult
	if s == nil || s.state == nil || ctx == nil || !r.valid() || !operationNetwork(network) || source == nil || observationKey == ([32]byte{}) {
		return out, organization.ErrInvalidInput
	}
	state := s.state()
	bounded, cancel := context.WithTimeout(ctx, state.source.config.Core.MaximumDuration)
	defer cancel()
	actor, err := state.actor(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	intent, err := identity.NewRequestIntent([]identity.FeatureField{text("configuration", state.config.ConfigurationID), text("sso-domain-profile", "selected-provider-initial-v1"), text("provider", r.ProviderID), number("provider-version", r.ProviderVersion), text("id", string(r.OrganizationID)), text("claim", string(r.ClaimID)), text("domain", r.Domain), number("ownership-version", r.OwnershipVersion), number("claim-version", r.ClaimVersion), number("challenge-generation", r.Generation)})
	if err != nil {
		return out, organization.ErrInvalidInput
	}
	p := &operationInvocation{state: state, op: organization.ApplyDomainProof, intent: intent}
	profile := &ssoDomainEvidenceProfile{fence: source}
	// This participant belongs solely to this serial request-key invocation.
	// Its existing preparation hook installs authenticated original metadata
	// before a command plan can be prepared; zero preparation cannot execute.
	p.prepareNative = func(ctx context.Context, service *Service, id identity.CommandID) (PreparedCommand, error) {
		command, err := service.core.PrepareDomainEvidence(ctx, organization.DomainEvidenceRequest{Claim: organization.DomainClaimRequest{Authentication: r.Authentication, CommandID: id, OrganizationID: r.OrganizationID, ClaimID: r.ClaimID, Domain: r.Domain, OrganizationVersion: r.OwnershipVersion, ClaimVersion: r.ClaimVersion, CorrelationID: string(id)}}, source)
		if err != nil {
			return PreparedCommand{}, err
		}
		input, err := command.Command().Input()
		if err != nil {
			return PreparedCommand{}, err
		}
		prepared, selected, err := source.PrepareSelectedDomainEvidenceConsumption(ctx, input.Binding, input.DomainClaim, input.DomainProof)
		if err != nil {
			return PreparedCommand{}, err
		}
		plan, err := prepared.Plan()
		if err != nil || !prepared.Matches(input.Binding, selected) || selected.Intent.OrganizationID != string(r.OrganizationID) || selected.Intent.ClaimID != string(r.ClaimID) || selected.Intent.Domain != r.Domain || selected.Intent.OwnershipVersion != r.OwnershipVersion || selected.Intent.ClaimVersion != r.ClaimVersion || selected.Intent.Generation != r.Generation || selected.Intent.ProviderID != r.ProviderID || selected.Intent.ProviderVersion != r.ProviderVersion {
			return PreparedCommand{}, organization.ErrForbidden
		}
		profile.preparation, profile.selected, profile.plan = prepared, selected, plan
		native, err := service.participant.mapCommand(command.Command())
		if err != nil {
			return PreparedCommand{}, err
		}
		return service.prepareMapped(ctx, command.Command(), native, network)
	}
	p.service, err = state.composeSSODomainEvidenceOperation(p, profile, source, observationKey)
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.Authentication.TenantID, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: string(organization.ApplyDomainProof)}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(state.config.RequestKeys.Policy.PolicyVersion), Request: authorization.Request{Tenant: authorization.TenantID(scope.TenantID), Subject: authorization.Subject{Kind: scope.ActorKind, ID: authorization.SubjectID(actor)}, Action: authorization.Action(scope.RouteID), Resource: authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}}}
	key, wire, err := p.service.config.Coordinator.ResolvePreparedRequestKey(bounded, scope, r.Key, intent, caller, p.feature(), p.service.participant)
	defer clear(wire)
	if err != nil {
		if p.failure != nil {
			return out, operationError(bounded, p.failure)
		}
		var uncertainty identity.UnknownCommitError
		if errors.As(err, &uncertainty) && uncertainty.CommandID == p.originalBinding.CommandID && uncertainty.CommandID != "" {
			out.StoreResult = operationCorrelation(p.originalBinding)
			out.Receipt = unknown(p.originalBinding)
		}
		return out, operationError(bounded, err)
	}
	binding, err := p.restoreInput(bounded, key, wire)
	if err != nil {
		return out, err
	}
	var result organization.StoreResult
	if binding == p.originalBinding {
		if p.retainedPreparedCommand.state == nil {
			return out, organization.ErrUnavailable
		}
		result, err = p.service.Execute(bounded, p.retainedPreparedCommand)
	} else {
		result, err = p.service.Recover(bounded, r.Authentication, Recovery{Binding: binding})
	}
	return (&DomainEvidenceService{service: p.service}).result(bounded, result, operationError(bounded, err))
}

func (s *operationServiceState) composeSSODomainEvidenceOperation(p *operationInvocation, profile *ssoDomainEvidenceProfile, source SSODomainEvidenceSource, key [32]byte) (*Service, error) {
	actor := *s.source.participant
	actor.operationInput, actor.operationRestore = p.prepareInput, p.restoreInput
	actor.config.DomainEvidence = &DomainEvidenceSource{observer: source, key: key}
	actor.ssoEvidence = profile
	audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{actor.repository.directory, audit, lifecycle, s.source.config.Risk, &actor, capabilitypg.NewParticipant()})
	if err != nil {
		return nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(actor.repository.pool, registry, s.config.Coordinator, s.config.RequestKeys)
	if err != nil {
		return nil, err
	}
	config := s.source.config
	config.Coordinator, config.Registry = coordinator, registry
	return NewService(&actor, config)
}
