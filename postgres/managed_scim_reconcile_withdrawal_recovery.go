package postgres

import (
	"bytes"
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// RecordSCIMManagedReconcileWithdrawalEffect attaches the exact provisional
// membership effect to its original native child, in that child's Work. Apply
// the reconcile-withdrawal effect migration before selecting the writer. This
// records no outcome independently: command, audit and effect commit together.
// Final authority/source and RequireDirectoryMembershipEffect checks remain
// mandatory. Never replace this method with an inactive-grant success probe.
func (r *Repository) RecordSCIMManagedReconcileWithdrawalEffect(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, effect DirectoryMembershipEffect) error {
	if r == nil || r.pool == nil || ctx == nil || effect.state == nil || effect.state.work != w || effect.state.command != command || effect.state.update == nil || effect.state.update.reconcile == nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	p := effect.state
	update := DirectoryMembershipUpdate{state: p.update}
	if err := r.RequireDirectoryMembershipEffect(ctx, w, owner, command, update, effect); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	i := p.update.input
	spec, _ := command.Feature()
	b := spec.Binding
	_, err := w.Exec(ctx, recordDirectoryMembershipSuccessorSQL,
		string(b.CommandID), string(b.TenantID), string(i.Source.OrganizationID), string(b.UserID), string(b.ActorID), b.OperationID, p.update.digest[:],
		strconv.FormatUint(update.BeforeVersion(), 10), strconv.FormatUint(update.AfterVersion(), 10),
		strconv.FormatUint(i.Organization.Version, 10), strconv.FormatUint(p.organizationVersion, 10), strconv.FormatUint(i.Organization.CredentialVersion, 10))
	return storageError(ctx, err)
}

// RecoverSCIMManagedReconcileWithdrawalEffect reads only the original child's
// atomic command effect through kernel recovery Work. A missing effect is not
// committed; a mismatched effect is unknown, never permission to reapply or
// adopt current membership. The returned organization version is the exact
// recorded successor, not current authority or permission to disclose a result.
// The native owner must authenticate its sealed original and recovery command
// identity, and retain original and current disclosure authority independently.
func (r *Repository) RecoverSCIMManagedReconcileWithdrawalEffect(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor, command identity.Command, update DirectoryMembershipUpdate) (kernel.RecoveryStatus, uint64, error) {
	if r == nil || r.pool == nil || ctx == nil || update.state == nil || update.state.reconcile == nil {
		return kernel.RecoveryUnknown, 0, identity.ForbiddenError{}
	}
	b, registration, lifecycle, err := w.FeatureScope(owner)
	spec, feature := command.Feature()
	if err != nil || !feature {
		return kernel.RecoveryUnknown, 0, identity.ForbiddenError{}
	}
	original, _, err := w.SCIMManagedReconcileWithdrawalCommandIdentity(owner)
	if err != nil || original != b {
		return kernel.RecoveryUnknown, 0, identity.ForbiddenError{}
	}
	if err := requireManagedSCIMReconcileWithdrawalScope(b, registration, lifecycle, spec, update); err != nil {
		return kernel.RecoveryUnknown, 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	rows, err := w.Query(ctx, `SELECT tenant_id,organization_id,user_id,actor_id,operation,fingerprint,before_version::text,after_version::text,directory_org_before::text,directory_org_after::text,directory_credential_version::text FROM organization.command_effects WHERE command_id=$1`, string(b.CommandID))
	if err != nil {
		return kernel.RecoveryUnknown, 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, 0, err
		}
		return kernel.RecoveryNotCommitted, 0, nil
	}
	var tenant, org, user, actor, operation, before, after, orgBefore, orgAfter, credential string
	var digest []byte
	if err := rows.Scan(&tenant, &org, &user, &actor, &operation, &digest, &before, &after, &orgBefore, &orgAfter, &credential); err != nil {
		return kernel.RecoveryUnknown, 0, err
	}
	if rows.Next() {
		return kernel.RecoveryUnknown, 0, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return kernel.RecoveryUnknown, 0, err
	}
	i := update.state.input
	version, versionErr := positive(orgAfter)
	if tenant != string(i.Source.TenantID) || org != string(i.Source.OrganizationID) || user != string(i.Source.UserID) || actor != string(i.ActorID) || operation != b.OperationID ||
		!bytes.Equal(digest, update.state.digest[:]) || before != strconv.FormatUint(update.BeforeVersion(), 10) || after != strconv.FormatUint(update.AfterVersion(), 10) ||
		orgBefore != strconv.FormatUint(i.Organization.Version, 10) || credential != strconv.FormatUint(i.Organization.CredentialVersion, 10) || versionErr != nil ||
		(version != i.Organization.Version && (i.Organization.Version == ^uint64(0) || version != i.Organization.Version+1)) {
		return kernel.RecoveryUnknown, 0, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, version, nil
}

// RecoverManagedSCIMReconcileMembershipWithdrawal supplies the original child's
// participant status without exposing a detached successor as authority.
func (r *Repository) RecoverManagedSCIMReconcileMembershipWithdrawal(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor, command identity.Command, update DirectoryMembershipUpdate) (kernel.RecoveryStatus, error) {
	status, _, err := r.RecoverSCIMManagedReconcileWithdrawalEffect(ctx, w, owner, command, update)
	return status, err
}

// RecoverSCIMManagedReconcileWithdrawalSuccessor verifies the original child's
// kernel-authenticated committed receipt against the atomic membership effect.
// It returns the original administrator observation with only the exact owner
// version replaced. It neither refreshes its deadline nor authenticates current
// permission; the caller must retain its independent current disclosure checks.
func (r *Repository) RecoverSCIMManagedReconcileWithdrawalSuccessor(ctx context.Context, update DirectoryMembershipUpdate, receipt identity.CommandResult) (organization.CredentialAuthorityObservation, error) {
	var zero organization.CredentialAuthorityObservation
	if r == nil || r.pool == nil || ctx == nil || update.state == nil || update.state.reconcile == nil {
		return zero, organization.ErrInvalidInput
	}
	i, c := update.state.input, update.state.reconcile.custody
	b := receipt.Binding
	registration := managedSCIMReconcileWithdrawalRegistration()
	field, err := update.Field()
	if err != nil {
		return zero, err
	}
	spec := identity.FeatureCommandSpec{Binding: b, Operation: registration.Operation, Fields: []identity.FeatureField{field}}
	if err := requireManagedSCIMReconcileWithdrawalScope(b, registration, kernel.LifecyclePlan{}, spec, update); err != nil {
		return zero, err
	}
	if receipt.Validate() != nil || receipt.Outcome != identity.CommitOutcomeCommitted || receipt.Feature == nil || receipt.Feature.Operation != registration.Operation || receipt.Feature.BeforeVersion != update.BeforeVersion() || receipt.Feature.AfterVersion != update.AfterVersion() {
		return zero, organization.ErrForbidden
	}
	successor, err := r.recoverDirectorySuccessor(ctx, i.Source.organizationQuery(), i.Organization, receipt, update.state.digest)
	if err != nil {
		return zero, err
	}
	a := c.Administrator
	a.Version = successor.Version
	return a, nil
}
