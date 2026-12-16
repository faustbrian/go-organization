package postgres_test

import (
	"errors"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func directoryCompanionSubjectConfig() organizationpg.PrivacyExportSubjectConfig {
	return organizationpg.PrivacyExportSubjectConfig{MaximumMemberships: 128, MaximumBytes: 64 << 10}
}

func newSubjectDirectoryCompanion(t *testing.T) *organizationpg.PrivacyDirectoryMembershipExportContributor {
	t.Helper()
	companion, err := organizationpg.NewPrivacyDirectoryMembershipExportContributor(organizationpg.PrivacyDirectoryMembershipExportConfig{
		MaximumOrganizations: 128, MaximumSourceKeysPerOrganization: 128, MaximumBytes: 64 << 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	return companion
}

func TestPrivacyExportSubjectDirectoryCompanionBoundary(t *testing.T) {
	// An interface accepting a descriptor-shaped adapter is not this API: the
	// selected directory owner must be the actual native reader instance.
	var construct func(organizationpg.PrivacyExportSubjectConfig, *organizationpg.PrivacyDirectoryMembershipExportContributor) (*organizationpg.PrivacyExportSubjectDirectoryCompanion, error) = organizationpg.NewPrivacyExportSubjectDirectoryCompanion
	companion := newSubjectDirectoryCompanion(t)
	contributor, err := construct(directoryCompanionSubjectConfig(), companion)
	if err != nil || contributor == nil {
		t.Fatal("explicit native directory companion could not be configured", err)
	}
	var _ kernel.PrivacyExportStagedContributor = contributor
	if contributor.Descriptor() != (kernel.ContributorDescriptor{Owner: "organization", ContractID: "organization/privacy-cut-v1", Version: 1}) {
		t.Fatal("paired static reader changed the organization owner")
	}
	if position, err := contributor.CapturePrivacyExportCut(t.Context(), kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("missing original cut Work produced a positive position")
	}
	if capture, err := contributor.CapturePrivacyExportFragment(t.Context(), kernel.PrivacyExportFragmentWork{}); err == nil || capture != (kernel.PrivacyExportFragmentCapture{}) {
		t.Fatal("missing original fragment Work produced subject data")
	}
	// These boundary checks deliberately do not mint Work or claim that a
	// configured companion is selected. Genuine admission must establish that.
}

func TestPrivacyExportSubjectDirectoryCompanionRejectsAbsentNativeOwner(t *testing.T) {
	for _, candidate := range []struct {
		name      string
		companion *organizationpg.PrivacyDirectoryMembershipExportContributor
	}{
		{name: "absent"},
		{name: "uninitialized", companion: new(organizationpg.PrivacyDirectoryMembershipExportContributor)},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			contributor, err := organizationpg.NewPrivacyExportSubjectDirectoryCompanion(directoryCompanionSubjectConfig(), candidate.companion)
			if !errors.Is(err, organization.ErrInvalidInput) || contributor != nil {
				t.Fatal("static directory profile accepted an unusable concrete owner", err)
			}
		})
	}
}

func TestPrivacyExportSubjectDirectoryCompanionRetainsStaticBounds(t *testing.T) {
	companion := newSubjectDirectoryCompanion(t)
	for _, invalid := range []organizationpg.PrivacyExportSubjectConfig{
		{},
		{MaximumMemberships: 1},
		{MaximumBytes: 1024},
		{MaximumMemberships: 4097, MaximumBytes: 1024},
		{MaximumMemberships: 1, MaximumBytes: 1},
		{MaximumMemberships: 1, MaximumBytes: 1 << 20},
	} {
		contributor, err := organizationpg.NewPrivacyExportSubjectDirectoryCompanion(invalid, companion)
		if !errors.Is(err, organization.ErrInvalidInput) || contributor != nil {
			t.Fatal("directory companion weakened static reader limits", invalid, err)
		}
	}
	for _, valid := range []organizationpg.PrivacyExportSubjectConfig{
		{MaximumMemberships: 1, MaximumBytes: 2},
		{MaximumMemberships: 4096, MaximumBytes: (1 << 20) - 4096},
	} {
		contributor, err := organizationpg.NewPrivacyExportSubjectDirectoryCompanion(valid, companion)
		if err != nil || contributor == nil {
			t.Fatal("directory companion rejected supported static limits", valid, err)
		}
	}
}
