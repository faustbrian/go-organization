package postgres

import (
	"context"
	"encoding/binary"
	"math"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// NewManagedSCIMDirectoryCommittedChild freezes one exact managed User DELETE
// receipt and source for an ordered successor proof. Its record ID is the SCIM
// resource ID, not the legacy SSO source digest. It accepts only the registered
// managed-v1 operation and service actor. Construction grants no authority:
// the caller must first authenticate the original receipt through the kernel.
func NewManagedSCIMDirectoryCommittedChild(source DirectoryMembershipSource, receipt identity.CommandResult) (DirectorySourceCommittedChild, error) {
	return newManagedSCIMDirectoryCommittedChild(source, receipt, managedSCIMMembershipDelete)
}

// NewManagedSCIMDirectoryCommittedReplaceChild freezes the exact source and
// advancing projection receipt of a managed User Replace child. The caller
// authenticates the original kernel receipt; only a retained source-bound
// withdrawal effect can prove an organization successor during recovery.
func NewManagedSCIMDirectoryCommittedReplaceChild(source DirectoryMembershipSource, receipt identity.CommandResult) (DirectorySourceCommittedChild, error) {
	if receipt.Feature == nil || receipt.Feature.BeforeVersion == 0 || receipt.Feature.BeforeVersion == math.MaxUint64 ||
		receipt.Feature.AfterVersion != receipt.Feature.BeforeVersion+1 {
		return DirectorySourceCommittedChild{}, organization.ErrForbidden
	}
	return newManagedSCIMDirectoryCommittedChild(source, receipt, managedSCIMMembershipReplaceDeactivation)
}

// NewManagedSCIMDirectoryCommittedPatchChild freezes the exact source and
// advancing projection receipt of a managed User PATCH child. An unchanged
// PATCH cannot supply a withdrawal successor. The caller authenticates the
// original kernel receipt; recovery additionally requires the matching retained
// source-bound withdrawal effect from that child's original Work.
func NewManagedSCIMDirectoryCommittedPatchChild(source DirectoryMembershipSource, receipt identity.CommandResult) (DirectorySourceCommittedChild, error) {
	if receipt.Feature == nil || receipt.Feature.BeforeVersion == 0 || receipt.Feature.BeforeVersion == math.MaxUint64 ||
		receipt.Feature.AfterVersion != receipt.Feature.BeforeVersion+1 {
		return DirectorySourceCommittedChild{}, organization.ErrForbidden
	}
	return newManagedSCIMDirectoryCommittedChild(source, receipt, managedSCIMMembershipPatchDeactivation)
}

func newManagedSCIMDirectoryCommittedChild(source DirectoryMembershipSource, receipt identity.CommandResult, profile managedSCIMMembershipOperation) (DirectorySourceCommittedChild, error) {
	binding := receipt.Binding
	operation := (managedSCIMMembershipWithdrawal{operation: profile}).registration().Operation
	if !source.validate() || binding.TenantID != source.TenantID || binding.UserID != source.UserID ||
		binding.RecordID != string(source.ResourceID) || binding.ActorKind != authorization.SubjectServiceAccount ||
		receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil ||
		receipt.Feature.Operation != operation || receipt.Validate() != nil {
		return DirectorySourceCommittedChild{}, organization.ErrForbidden
	}
	return DirectorySourceCommittedChild{
		partition: directorySuccessorPartition{source.TenantID, source.OrganizationID, source.ProviderID, source.ConnectionID},
		binding:   binding, digest: managedSCIMDirectorySuccessorBinding(source, binding),
		before: receipt.Feature.BeforeVersion, after: receipt.Feature.AfterVersion, managedSCIM: true,
	}, nil
}

// RecoverManagedSCIMDirectorySuccessorChain recovers continuation of the
// original admission from 1..1000 exact authenticated managed User DELETE,
// Replace-deactivation or PATCH-deactivation children. Their retained effects
// form a chain anchored at original.Version and ending at the current active
// owner/version. Different Users and ordinary Group work may interleave, but an
// unproved organization advance cannot be skipped. All children must share one source partition,
// service actor and parent correlation, with the original credential version.
//
// Only Version changes in the returned original observation. Neither a fresh
// current observation nor recovery extends original timestamps or credentials.
// This read writes no memberships and authenticates no receipt or admission;
// the caller owns authenticated kernel recovery and the exact prefix selection.
// Fence the returned observation inside subsequent Work. Fresh terminal
// disclosure remains a separate authorization/current-state comparison.
// Missing, mismatched, expired or superseded evidence returns zero observation.
// Inputs must not be mutated concurrently.
func (r *Repository) RecoverManagedSCIMDirectorySuccessorChain(ctx context.Context, original, current organization.CredentialAuthorityObservation, children []DirectorySourceCommittedChild) (organization.CredentialAuthorityObservation, error) {
	var zero organization.CredentialAuthorityObservation
	if r == nil || r.pool == nil || ctx == nil || len(children) == 0 || len(children) > 1000 {
		return zero, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	query := organization.CredentialAuthorityQuery{TenantID: original.TenantID, OrganizationID: original.OrganizationID}
	now := time.Now().UTC()
	if original.Validate(query, now) != nil || current.Validate(query, now) != nil ||
		original.CredentialVersion != current.CredentialVersion || current.Version < original.Version {
		return zero, organization.ErrForbidden
	}
	for _, child := range children {
		if !child.managedSCIM {
			return zero, organization.ErrForbidden
		}
	}
	ctx, cancel := context.WithTimeout(ctx, min(r.maximum, time.Until(original.ValidUntil)))
	defer cancel()
	if err := r.validateDirectorySourceSuccessorChain(ctx, current, children, original.Version); err != nil {
		return zero, err
	}
	if original.Validate(query, time.Now().UTC()) != nil {
		return zero, organization.ErrForbidden
	}
	original.Version = current.Version
	return original, nil
}

func managedSCIMDirectorySuccessorBinding(source DirectoryMembershipSource, binding identity.CommandBinding) [32]byte {
	command := directoryMembershipSuccessorBinding(binding)
	framed := append([]byte(nil), command[:]...)
	// SCIM's resource ID does not encode these source selectors, unlike the
	// legacy SSO RecordID. Bind them explicitly to prevent scope substitution.
	for _, field := range [...]string{string(source.OrganizationID), string(source.ProviderID), string(source.ConnectionID), string(source.ResourceID)} {
		framed = binary.AppendUvarint(framed, uint64(len(field)))
		framed = append(framed, field...)
	}
	return directoryMembershipDigest("organization.managed-scim-membership.successor-binding.v1", framed)
}
