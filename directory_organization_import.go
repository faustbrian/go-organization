package organization

import (
	"errors"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
)

// DirectorySourceID identifies a configured external directory, not an actor
// or an authority token. It is compared exactly within a tenant.
type DirectorySourceID string

// DirectoryExternalID is an opaque identifier assigned by one directory. Its
// spelling establishes neither canonical organization identity nor membership.
type DirectoryExternalID string

// DirectoryOrganizationSourceState describes only the verified source mapping.
// It is independent of local organization status and membership authority.
type DirectoryOrganizationSourceState uint8

const (
	// DirectoryOrganizationSourcePresent reports a live source mapping.
	DirectoryOrganizationSourcePresent DirectoryOrganizationSourceState = 1
	// DirectoryOrganizationSourceTombstone preserves a terminal source mapping.
	DirectoryOrganizationSourceTombstone DirectoryOrganizationSourceState = 2
)

// DirectoryOrganizationImportSnapshot binds one exact source key to a canonical
// organization. SourceVersion orders snapshots only for that key; it is not the
// local organization, credential, or membership version. The native owner must
// apply its canonical-ID policy and authorize the configured source and actor
// separately. This value confers no ownership, membership, or bootstrap authority.
type DirectoryOrganizationImportSnapshot struct {
	TenantID       identity.TenantID
	SourceID       DirectorySourceID
	ExternalID     DirectoryExternalID
	OrganizationID ID
	SourceVersion  uint64
	State          DirectoryOrganizationSourceState
}

// Validate checks bounded source shape without normalizing identifiers, applying
// a canonical-ID policy, or establishing authentication or authorization.
func (s DirectoryOrganizationImportSnapshot) Validate() error {
	if !safeID(string(s.TenantID)) || !safeID(string(s.SourceID)) ||
		!safeID(string(s.ExternalID)) || !safeID(string(s.OrganizationID)) || s.SourceVersion == 0 {
		return ErrInvalidInput
	}
	if s.State != DirectoryOrganizationSourcePresent && s.State != DirectoryOrganizationSourceTombstone {
		return ErrInvalidInput
	}
	return nil
}

// Format does not disclose external or canonical identity values in diagnostics.
func (DirectoryOrganizationImportSnapshot) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.DirectoryOrganizationImportSnapshot(redacted)")
}

// DirectoryOrganizationImportDisposition describes a source mapping transition,
// not a local status change or transaction result. Zero is invalid.
type DirectoryOrganizationImportDisposition uint8

const (
	// DirectoryOrganizationImportInsert reserves the first exact binding.
	DirectoryOrganizationImportInsert DirectoryOrganizationImportDisposition = iota + 1
	// DirectoryOrganizationImportAdvance retains the binding at a newer version.
	DirectoryOrganizationImportAdvance
	// DirectoryOrganizationImportUnchanged is an exact replay of retained state.
	DirectoryOrganizationImportUnchanged
)

var (
	// ErrDirectoryOrganizationImportConflict denies a remapped key or changed
	// same-version snapshot without disclosing the retained mapping.
	ErrDirectoryOrganizationImportConflict = errors.New("organization: directory organization import conflict")
	// ErrDirectoryOrganizationImportStale denies a source version older than retained state.
	ErrDirectoryOrganizationImportStale = errors.New("organization: directory organization import stale")
	// ErrDirectoryOrganizationImportTerminal denies resurrection of a tombstoned mapping.
	ErrDirectoryOrganizationImportTerminal = errors.New("organization: directory organization import terminal")
)

// PlanDirectoryOrganizationImport compares incoming with a snapshot read by the
// native owner, without mutation or IO. Nil current means no mapping exists in
// the exact source scope. Storage must still enforce uniqueness in both
// directions and apply the decision atomically with current authorization and
// any local organization mutation. A tombstone may be recorded or advanced but
// never become present again. Source presence must not activate a locally
// blocked organization, change membership, or grant owner/bootstrap authority.
func PlanDirectoryOrganizationImport(current *DirectoryOrganizationImportSnapshot, incoming DirectoryOrganizationImportSnapshot) (DirectoryOrganizationImportDisposition, error) {
	if err := incoming.Validate(); err != nil {
		return 0, err
	}
	if current == nil {
		return DirectoryOrganizationImportInsert, nil
	}
	if err := current.Validate(); err != nil {
		return 0, err
	}
	if current.TenantID != incoming.TenantID || current.SourceID != incoming.SourceID ||
		current.ExternalID != incoming.ExternalID || current.OrganizationID != incoming.OrganizationID {
		return 0, ErrDirectoryOrganizationImportConflict
	}
	if incoming.SourceVersion < current.SourceVersion {
		return 0, ErrDirectoryOrganizationImportStale
	}
	if incoming.SourceVersion == current.SourceVersion {
		if incoming.State != current.State {
			return 0, ErrDirectoryOrganizationImportConflict
		}
		return DirectoryOrganizationImportUnchanged, nil
	}
	if current.State == DirectoryOrganizationSourceTombstone && incoming.State == DirectoryOrganizationSourcePresent {
		return 0, ErrDirectoryOrganizationImportTerminal
	}
	return DirectoryOrganizationImportAdvance, nil
}
