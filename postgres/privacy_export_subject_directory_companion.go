package postgres

import (
	"context"

	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// PrivacyExportSubjectDirectoryCompanion exports the native organization subject
// partition alongside one exact native directory reader. Both instances must be
// selected as staged owners by the original export. Only directory-role absence
// is delegated; all other static-reader bounds and unsupported-role denials
// remain in force. The default PrivacyExportSubjectContributor is unchanged.
//
// The immutable reader retains no Store, transaction or copied authority. Calls
// borrow their original serial-use Work; concurrent calls need separate Work.
// Construction neither qualifies directory history nor activates an export.
type PrivacyExportSubjectDirectoryCompanion struct {
	config    PrivacyExportSubjectConfig
	directory *PrivacyDirectoryMembershipExportContributor
}

var _ kernel.PrivacyExportStagedContributor = (*PrivacyExportSubjectDirectoryCompanion)(nil)

// NewPrivacyExportSubjectDirectoryCompanion selects the organization reader and
// its exact native directory peer. Invalid static bounds, a nil directory reader
// or an uninitialized directory reader return ErrInvalidInput without IO.
// Install the same visibility and subject-index schemas as the default reader,
// plus the directory reader's required schemas and qualified writer cohort.
func NewPrivacyExportSubjectDirectoryCompanion(config PrivacyExportSubjectConfig, directory *PrivacyDirectoryMembershipExportContributor) (*PrivacyExportSubjectDirectoryCompanion, error) {
	if !validPrivacySubjectConfig(config) || directory == nil || !validPrivacyDirectoryMembershipExportConfig(directory.config) {
		return nil, organization.ErrInvalidInput
	}
	return &PrivacyExportSubjectDirectoryCompanion{config: config, directory: directory}, nil
}

func (*PrivacyExportSubjectDirectoryCompanion) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "organization", ContractID: "organization/privacy-cut-v1", Version: 1}
}

func (p *PrivacyExportSubjectDirectoryCompanion) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if p == nil || ctx == nil || !validPrivacySubjectConfig(p.config) ||
		p.directory == nil || !validPrivacyDirectoryMembershipExportConfig(p.directory.config) {
		return 0, organization.ErrInvalidInput
	}
	return capturePrivacySubjectCut(ctx, w, p, p.config, p.directory)
}

func (p *PrivacyExportSubjectDirectoryCompanion) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	if p == nil || ctx == nil || !validPrivacySubjectConfig(p.config) ||
		p.directory == nil || !validPrivacyDirectoryMembershipExportConfig(p.directory.config) {
		return kernel.PrivacyExportFragmentCapture{}, organization.ErrInvalidInput
	}
	return capturePrivacySubjectFragment(ctx, w, p, p.config, p.directory)
}
