package postgres

import (
	"context"
	"time"

	organization "github.com/faustbrian/go-organization"
)

// RecoverSSODirectorySourceSuccessorChain continues the original admission
// through 1..1000 exact original SSO User grant/withdrawal and team-role children.
// The caller must independently authenticate each committed receipt through
// the kernel and supply every authority-changing child in the observed prefix;
// ordinary Group work may interleave. Managed SCIM children are not accepted.
//
// One bounded primary read requires durable effects anchored at original.Version
// and ending at the current active owner/version, with one source partition,
// service actor, batch correlation and unchanged credential version. An unrelated
// organization advance, absent effect or expired observation fails closed.
// Only Version changes in the returned original observation: freshness and all
// other original facts are never renewed from current. This read authenticates
// no receipt, grants no authority and writes no state. Subsequent protected Work
// must still fence the returned owner facts. Inputs must not be mutated concurrently.
// Failures return a zero observation.
func (r *Repository) RecoverSSODirectorySourceSuccessorChain(ctx context.Context, original, current organization.CredentialAuthorityObservation, children []DirectorySourceCommittedChild) (organization.CredentialAuthorityObservation, error) {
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
		if child.managedSCIM {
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
