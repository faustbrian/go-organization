package postgres

import (
	"context"

	auditpg "github.com/faustbrian/go-audit/postgres"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// SSODomainEvidenceFence is the native SSO selected-slot owner. Calls borrow
// Organization's original serial Work after its current organization/claim locks.
// expectedOrganizationVersion is the original version before the proof write,
// or its exact successor during the final check. No transaction may escape.
// The owner must fence the original browser, selected issuance and exclusive
// expiry without network observation, new proof authority or another command.
type SSODomainEvidenceFence interface {
	RequireSelectedDomainEvidence(context.Context, kernel.Work, kernel.SSODomainEvidenceConsumptionContributor, identity.Command, kernel.SSODomainChallengeConsumption, kernel.SSODomainChallengeIssuanceSelection, uint64) error
}

// SSODomainEvidenceSource is a deployment-selected native SSO observer and
// original-issuance owner, never an HTTP-selected collaborator. Observation runs
// once outside durable locks. Preparation authenticates its original grant for
// the exact Organization-issued command; only protected Work can consume it.
type SSODomainEvidenceSource interface {
	organization.DomainEvidenceObserver
	SSODomainEvidenceFence
	PrepareSelectedDomainEvidenceConsumption(context.Context, identity.CommandBinding, organization.DomainClaim, organization.DomainProof) (kernel.SSODomainChallengeConsumption, kernel.SSODomainChallengeIssuanceSelection, error)
}

// PrepareSSODomainEvidence composes the configured native SSO source with the
// existing Organization observation command, capability owner and proof writer.
// source and observationKey are trusted deployment selection, not request data.
// It opens no transaction, commits no proof and never selects a legacy observer
// or capability-free fallback. Apply the returned exact command through its
// returned facade; unknown outcomes require original-command recovery.
func (s *Service) PrepareSSODomainEvidence(ctx context.Context, request organization.DomainEvidenceRequest, network string, source SSODomainEvidenceSource, observationKey [32]byte, coordinator kernel.CoordinatorConfig) (*DomainEvidenceService, organization.DomainEvidenceCommand, error) {
	var zero organization.DomainEvidenceCommand
	if s == nil || s.core == nil || s.participant == nil || ctx == nil || source == nil || observationKey == ([32]byte{}) {
		return nil, zero, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Core.MaximumDuration)
	defer cancel()
	command, err := s.core.PrepareDomainEvidence(bounded, request, source)
	if err != nil {
		return nil, zero, err
	}
	input, err := command.Command().Input()
	if err != nil {
		return nil, zero, err
	}
	prepared, selected, err := source.PrepareSelectedDomainEvidenceConsumption(bounded, input.Binding, input.DomainClaim, input.DomainProof)
	if err != nil {
		return nil, zero, err
	}
	participant := *s.participant
	participant.config.DomainEvidence = &DomainEvidenceSource{observer: source, key: observationKey}
	service, err := NewSSODomainEvidenceService(&participant, s.config, coordinator, prepared, selected, source)
	if err != nil {
		return nil, zero, err
	}
	// Organization commands retain the exact core service that issued them
	// (organization.Service.Execute checks owner identity). Selecting native
	// participants must not replace that original command authority.
	service.core = s.core
	native, err := service.participant.mapCommand(command.Command())
	if err != nil {
		return nil, zero, err
	}
	owned, err := service.prepareMapped(bounded, command.Command(), native, network)
	if err != nil {
		return nil, zero, err
	}
	return &DomainEvidenceService{service: service, authentication: request.Claim.Authentication, network: network, prepared: owned}, command, nil
}

type ssoDomainEvidenceProfile struct {
	preparation kernel.SSODomainChallengeConsumption
	selected    kernel.SSODomainChallengeIssuanceSelection
	plan        kernel.CapabilityPlan
	fence       SSODomainEvidenceFence
}

// NewSSODomainEvidenceService selects only ApplyDomainProof for one original
// Kernel-authenticated native SSO consumption preparation. The configured
// DomainEvidenceSource still owns external observation; this profile neither
// manufactures an observation nor replaces Organization's existing proof write.
// Every protected effect, native one-use consumption, audit and event uses the
// same original proof command and sole coordinator Work. Legacy services remain
// unchanged. Borrowed native owners must outlive the invocation and recovery.
func NewSSODomainEvidenceService(participant *Contributor, config ServiceConfig, coordinator kernel.CoordinatorConfig, preparation kernel.SSODomainChallengeConsumption, selected kernel.SSODomainChallengeIssuanceSelection, fence SSODomainEvidenceFence) (*Service, error) {
	plan, err := preparation.Plan()
	if err != nil || participant == nil || participant.repository == nil || config.Risk == nil || fence == nil || plan.Purpose != "identity.sso.domain-verify" || plan.MaxUses != 1 || plan.ProofFingerprint != selected.Digest || !plan.ExpiresAt.Equal(selected.ExpiresAt) {
		return nil, organization.ErrInvalidInput
	}
	owned := *participant
	owned.ssoEvidence = &ssoDomainEvidenceProfile{preparation: preparation, selected: selected, plan: plan, fence: fence}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{participant.repository.directory, audits, lifecycle, &owned, config.Risk, capabilitypg.NewParticipant()})
	if err != nil {
		return nil, err
	}
	root, err := kernel.NewCoordinator(participant.repository.pool, registry, coordinator)
	if err != nil {
		return nil, err
	}
	config.Registry, config.Coordinator = registry, root
	return NewService(&owned, config)
}

var _ kernel.SSODomainEvidenceConsumptionContributor = (*Contributor)(nil)

func (p *Contributor) ValidateSSODomainEvidenceConsumption(command identity.Command, plan kernel.CapabilityPlan) error {
	if p == nil || p.ssoEvidence == nil {
		return organization.ErrForbidden
	}
	selected := p.ssoEvidence
	c, err := p.decode(command)
	if err != nil || c.operation != organization.ApplyDomainProof || !selected.preparation.Matches(c.spec.Binding, selected.selected) || plan != selected.plan ||
		c.org.Version != selected.selected.Intent.OwnershipVersion || string(c.domainClaim.ID) != selected.selected.Intent.ClaimID || c.domainClaim.Domain != selected.selected.Intent.Domain || c.domainClaim.Version != selected.selected.Intent.ClaimVersion ||
		c.domainProof.ProofVersion != 1 || c.domainProof.Revoked || c.domainProof.ObservedAt.Before(selected.selected.IssuedAt) || c.domainProof.ExpiresAt.After(selected.selected.ExpiresAt) {
		return organization.ErrForbidden
	}
	method := organization.DomainDNS
	if selected.selected.Intent.Method == "https" {
		method = organization.DomainHTTPS
	}
	if c.domainProof.Method != method {
		return organization.ErrForbidden
	}
	return nil
}

func (p *Contributor) requireSelectedSSODomainEvidence(ctx context.Context, w kernel.Work, command identity.Command, organizationVersion uint64) error {
	if p.ssoEvidence == nil {
		return nil
	}
	selected := p.ssoEvidence
	if err := p.ValidateSSODomainEvidenceConsumption(command, selected.plan); err != nil {
		return err
	}
	if err := w.RequireSSODomainEvidenceConsumption(ctx, p, command, selected.preparation, selected.selected); err != nil {
		return err
	}
	return selected.fence.RequireSelectedDomainEvidence(ctx, w, p, command, selected.preparation, selected.selected, organizationVersion)
}
