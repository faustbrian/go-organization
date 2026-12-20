package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func TestSSODomainEvidenceRequiresAuthenticatedNativePreparation(t *testing.T) {
	for _, owner := range []*Contributor{nil, {}} {
		service, err := NewSSODomainEvidenceService(owner, ServiceConfig{}, kernel.CoordinatorConfig{}, kernel.SSODomainChallengeConsumption{}, kernel.SSODomainChallengeIssuanceSelection{}, nil)
		if !errors.Is(err, organization.ErrInvalidInput) || service != nil {
			t.Fatal("unconfigured proof service admitted scalar or absent consumption")
		}
	}
}

func TestSSODomainEvidencePreparationRejectsMissingNativeOwner(t *testing.T) {
	for _, service := range []*Service{nil, {}} {
		facade, command, err := service.PrepareSSODomainEvidence(context.Background(), organization.DomainEvidenceRequest{}, "127.0.0.1", nil, [32]byte{}, kernel.CoordinatorConfig{})
		if !errors.Is(err, organization.ErrInvalidInput) || facade != nil || command != (organization.DomainEvidenceCommand{}) {
			t.Fatal("missing current/native source created proof preparation", err)
		}
	}
}

func TestSSODomainEvidenceUnselectedContributorCannotConsumeCapability(t *testing.T) {
	for _, owner := range []*Contributor{nil, {}} {
		native, ok := any(owner).(kernel.SSODomainEvidenceConsumptionContributor)
		if !ok {
			t.Fatal("Organization has no exact selected-generation proof contributor")
		}
		if err := native.ValidateSSODomainEvidenceConsumption(identity.Command{}, kernel.CapabilityPlan{}); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("ordinary Organization contributor acquired selected consumption", err)
		}
	}
}
