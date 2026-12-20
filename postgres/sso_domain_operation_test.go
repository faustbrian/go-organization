package postgres

import (
	"errors"
	"testing"

	organization "github.com/faustbrian/go-organization"
)

func TestSSODomainEvidenceOperationRejectsMissingKeyedOwner(t *testing.T) {
	for _, service := range []*OperationService{nil, {}} {
		result, err := service.ApplySSODomainEvidence(t.Context(), SSODomainEvidenceOperationRequest{}, "127.0.0.1", nil, [32]byte{})
		if !errors.Is(err, organization.ErrInvalidInput) || result.Proof != (organization.DomainProof{}) {
			t.Fatal("unconfigured keyed proof operation admitted", err)
		}
	}
}
