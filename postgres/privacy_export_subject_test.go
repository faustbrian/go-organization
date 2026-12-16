package postgres_test

import (
	"errors"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestPrivacyExportSubjectContributorBoundary(t *testing.T) {
	config := organizationpg.PrivacyExportSubjectConfig{MaximumMemberships: 128, MaximumBytes: 64 << 10}
	contributor, err := organizationpg.NewPrivacyExportSubjectContributor(config)
	if err != nil {
		t.Fatal("native static subject contributor unavailable", err)
	}
	var _ kernel.PrivacyExportStagedContributor = contributor
	if contributor.Descriptor() != (kernel.ContributorDescriptor{Owner: "organization", ContractID: "organization/privacy-cut-v1", Version: 1}) {
		t.Fatal("native subject contributor has a foreign owner")
	}
	if position, err := contributor.CapturePrivacyExportCut(t.Context(), kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("zero cut Work produced a positive native position")
	}
	if result, err := contributor.CapturePrivacyExportFragment(t.Context(), kernel.PrivacyExportFragmentWork{}); err == nil || result != (kernel.PrivacyExportFragmentCapture{}) {
		t.Fatal("zero fragment Work staged native subject data")
	}
	for _, invalid := range []organizationpg.PrivacyExportSubjectConfig{{}, {MaximumMemberships: 1}, {MaximumBytes: 1}, {MaximumMemberships: 4097, MaximumBytes: 1024}, {MaximumMemberships: 1, MaximumBytes: 1 << 20}} {
		if _, err := organizationpg.NewPrivacyExportSubjectContributor(invalid); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("unbounded native subject reader configuration accepted", err)
		}
	}
}
