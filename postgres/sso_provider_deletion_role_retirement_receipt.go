package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// SSOProviderDeletionRoleRetirementReceipt is immutable exact-command batch
// evidence, not a signed consumer acknowledgement. Scope retains the command's
// original ExpectedRevision even after later batches advance the checkpoint.
// This owned value contains no live authority and may be copied freely.
type SSOProviderDeletionRoleRetirementReceipt struct {
	// CommandID identifies the exact committed batch.
	CommandID identity.CommandID
	// Scope records the original input, including its expected revision.
	Scope SSOProviderDeletionRoleRetirementScope
	// Result records the batch's original outcome, even after progress advances.
	Result SSOProviderDeletionRoleRetirementResult
}

// SSOProviderDeletionRoleRetirementCheckpoint is a current storage observation,
// not evidence that a particular command committed. Scope retains the requested
// scope; Revision is the current revision, independent of ExpectedRevision.
// Exhaustion without a positive exact-command receipt cannot acknowledge the
// organization lifecycle consumer, including checkpoints predating this API.
type SSOProviderDeletionRoleRetirementCheckpoint struct {
	// Scope identifies the requested source and cascade.
	Scope SSOProviderDeletionRoleRetirementScope
	// Revision is the latest committed retirement revision.
	Revision uint64
	// Exhausted reports whether the source has any unretired links left.
	Exhausted bool
}

// RetireSSOProviderRoleLinksWithReceipt performs the original bounded retirement
// and appends exact-command evidence in the same borrowed Work. It keeps the
// original operation, feature output, CAS and retention rules unchanged. Install
// SSOProviderDeletionRoleRetirementReceiptMigrationSource before enabling it.
// Only the original owner's ApplyFeature invocation may write evidence; the
// caller must propagate any error and abort Work. This method owns no command
// journal, transaction, recovery engine, or consumer acknowledgement.
func (r *Repository) RetireSSOProviderRoleLinksWithReceipt(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	command identity.Command, scope SSOProviderDeletionRoleRetirementScope, current organization.CredentialAuthorityObservation,
) (SSOProviderDeletionRoleRetirementResult, error) {
	var zero SSOProviderDeletionRoleRetirementResult
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !scope.valid() {
		return zero, organization.ErrInvalidInput
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	binding, _, _, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return zero, err
	}
	result, err := r.RetireSSOProviderRoleLinks(ctx, w, owner, command, scope, current)
	if err != nil {
		return zero, err
	}
	args := roleRetirementReceiptArguments(binding.CommandID, scope)
	args = append(args, strconv.FormatUint(result.Revision, 10), int64(result.Retired), result.Exhausted)
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	n, err := w.Exec(ctx, insertSSOProviderRoleRetirementReceiptSQL, args...)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	return result, nil
}

// ObserveSSOProviderRoleRetirementReceipt returns an owned exact-command batch
// only when every original scope dimension matches, including ExpectedRevision.
// Missing and foreign receipts return false and a zero value, not noncommit.
// The trusted caller must separately authorize disclosure and current SSO scope;
// this uncached primary-store read grants no authentication or deletion authority.
func (r *Repository) ObserveSSOProviderRoleRetirementReceipt(ctx context.Context, command identity.CommandID, scope SSOProviderDeletionRoleRetirementScope) (SSOProviderDeletionRoleRetirementReceipt, bool, error) {
	var zero SSOProviderDeletionRoleRetirementReceipt
	if r == nil || r.pool == nil || ctx == nil || !scope.valid() {
		return zero, false, organization.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(command)); err != nil {
		return zero, false, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var revision string
	var retired int16
	var exhausted bool
	err := r.pool.Raw().QueryRow(ctx, selectSSOProviderRoleRetirementReceiptSQL, roleRetirementReceiptArguments(command, scope)...).Scan(&revision, &retired, &exhausted)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, storageError(ctx, err)
	}
	resultingRevision, err := positive(revision)
	if err != nil || resultingRevision != scope.ExpectedRevision+1 || retired < 0 || retired > 64 || exhausted != (retired < 64) {
		return zero, false, organization.ErrUnavailable
	}
	return SSOProviderDeletionRoleRetirementReceipt{CommandID: command, Scope: scope,
		Result: SSOProviderDeletionRoleRetirementResult{Revision: resultingRevision, Retired: uint16(retired), Exhausted: exhausted}}, true, nil
}

// ObserveSSOProviderRoleRetirementCheckpoint reads the current exact source and
// cascade checkpoint. ExpectedRevision is not a filter: a later checkpoint is
// observable but never proves the queried command's outcome. Missing or foreign
// scope returns false. The caller separately authorizes this raw storage fact.
func (r *Repository) ObserveSSOProviderRoleRetirementCheckpoint(ctx context.Context, scope SSOProviderDeletionRoleRetirementScope) (SSOProviderDeletionRoleRetirementCheckpoint, bool, error) {
	var zero SSOProviderDeletionRoleRetirementCheckpoint
	if r == nil || r.pool == nil || ctx == nil || !scope.valid() {
		return zero, false, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var revision string
	var exhausted bool
	args := roleRetirementReceiptArguments("", scope)
	err := r.pool.Raw().QueryRow(ctx, selectSSOProviderRoleRetirementCurrentSQL, args[:7]...).Scan(&revision, &exhausted)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, storageError(ctx, err)
	}
	current, err := strconv.ParseUint(revision, 10, 64)
	if err != nil {
		return zero, false, organization.ErrUnavailable
	}
	return SSOProviderDeletionRoleRetirementCheckpoint{Scope: scope, Revision: current, Exhausted: exhausted}, true, nil
}

// ObserveSSOProviderRoleRetirementTerminalReceipt selects the exact exhausted
// batch from the current checkpoint, without asking a caller for its command ID.
// Scope.ExpectedRevision must be zero as a lookup selector; the returned Scope
// contains the actual original batch revision. Missing, foreign and unreceipted
// legacy exhaustion return false. This trusted primary read requires separate
// caller authorization and does not itself acknowledge the lifecycle consumer.
func (r *Repository) ObserveSSOProviderRoleRetirementTerminalReceipt(ctx context.Context, scope SSOProviderDeletionRoleRetirementScope) (SSOProviderDeletionRoleRetirementReceipt, bool, error) {
	var zero SSOProviderDeletionRoleRetirementReceipt
	if r == nil || r.pool == nil || ctx == nil || !scope.valid() || scope.ExpectedRevision != 0 {
		return zero, false, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	args := roleRetirementReceiptArguments("", scope)
	var raw []byte
	var expected, revision string
	var retired int16
	err := r.pool.Raw().QueryRow(ctx, selectSSOProviderRoleRetirementTerminalReceiptSQL, args[:7]...).Scan(&raw, &expected, &revision, &retired)
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, false, nil
	}
	if err != nil {
		return zero, false, storageError(ctx, err)
	}
	return terminalRoleRetirementReceipt(scope, raw, expected, revision, retired)
}

// ObserveSSOProviderRoleRetirementTerminalReceiptInWork reads the same exact
// terminal proof only in the acknowledgement owner's original ApplyFeature or
// final commit invocation. It validates command custody, registered operation,
// tenant/cascade and the complete zero-revision lookup scope from scope.Fields.
// Other acknowledgement fields may coexist. The caller owns SSO authorization,
// current provider/cascade fences and signed acknowledgement composition.
func (r *Repository) ObserveSSOProviderRoleRetirementTerminalReceiptInWork(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, scope SSOProviderDeletionRoleRetirementScope) (SSOProviderDeletionRoleRetirementReceipt, bool, error) {
	var zero SSOProviderDeletionRoleRetirementReceipt
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !scope.valid() || scope.ExpectedRevision != 0 {
		return zero, false, organization.ErrInvalidInput
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return zero, false, err
	}
	binding, feature, _, err := w.FeatureScope(owner)
	operation := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.apply-organization-ack",
		SchemaID: "sso-provider-deletion-apply-organization-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-apply-organization-ack", Version: 1}
	spec, ok := command.Feature()
	if err != nil || feature.Operation != operation || feature.Contributor != descriptor || !ok || spec.Operation != operation ||
		spec.Binding != binding || binding.TenantID != scope.TenantID || binding.RecordID != string(scope.CascadeID) {
		return zero, false, identity.ForbiddenError{}
	}
	wanted, _ := scope.Fields()
	for _, field := range wanted {
		found := false
		for _, actual := range spec.Fields {
			if actual.Name != field.Name {
				continue
			}
			if found || !reflect.DeepEqual(actual.Value, field.Value) {
				return zero, false, identity.ForbiddenError{}
			}
			found = true
		}
		if !found {
			return zero, false, identity.ForbiddenError{}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	args := roleRetirementReceiptArguments("", scope)
	rows, err := w.Query(ctx, selectSSOProviderRoleRetirementTerminalReceiptSQL, args[:7]...)
	if err != nil {
		return zero, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return zero, false, rows.Err()
	}
	var raw []byte
	var expected, revision string
	var retired int16
	if err := rows.Scan(&raw, &expected, &revision, &retired); err != nil {
		return zero, false, err
	}
	if rows.Next() {
		return zero, false, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return zero, false, err
	}
	return terminalRoleRetirementReceipt(scope, raw, expected, revision, retired)
}

func terminalRoleRetirementReceipt(scope SSOProviderDeletionRoleRetirementScope, raw []byte, expected, revision string, retired int16) (SSOProviderDeletionRoleRetirementReceipt, bool, error) {
	var zero SSOProviderDeletionRoleRetirementReceipt
	command, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(raw))
	if err != nil || retired < 0 || retired >= 64 {
		return zero, false, organization.ErrUnavailable
	}
	scope.ExpectedRevision, err = strconv.ParseUint(expected, 10, 64)
	if err != nil || !scope.valid() {
		return zero, false, organization.ErrUnavailable
	}
	resulting, err := positive(revision)
	if err != nil || resulting != scope.ExpectedRevision+1 {
		return zero, false, organization.ErrUnavailable
	}
	return SSOProviderDeletionRoleRetirementReceipt{CommandID: command, Scope: scope,
		Result: SSOProviderDeletionRoleRetirementResult{Revision: resulting, Retired: uint16(retired), Exhausted: true}}, true, nil
}

// RecoverSSOProviderRoleRetirementReceipt supplies exact positive or absence
// evidence only inside the original registered owner's RecoveryWork invocation.
// An exact retained receipt proves this participant committed even after later
// batches. A missing receipt proves absence only at its unchanged checkpoint
// (or before its first checkpoint), with the exact permanent source tombstone.
// An advanced or foreign checkpoint without exact evidence stays Unknown; old
// pre-receipt effects must not become a false NotCommitted result. The original
// coordinator alone combines participant evidence into a command outcome.
func (r *Repository) RecoverSSOProviderRoleRetirementReceipt(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor, scope SSOProviderDeletionRoleRetirementScope) (kernel.RecoveryStatus, error) {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !scope.valid() {
		return kernel.RecoveryUnknown, organization.ErrInvalidInput
	}
	binding, feature, lifecycle, err := w.FeatureScope(owner)
	if err != nil || binding.TenantID != scope.TenantID || binding.RecordID != string(scope.CascadeID) ||
		feature.Contributor != SSOProviderDeletionRoleRetirementDescriptor() || feature.Operation != SSOProviderDeletionRoleRetirementOperation() || lifecycle != scope.Transition() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var status string
	rows, err := w.Query(ctx, recoverSSOProviderRoleRetirementReceiptSQL, roleRetirementReceiptArguments(binding.CommandID, scope)...)
	if err := one(rows, err, &status); err != nil {
		return kernel.RecoveryUnknown, err
	}
	switch status {
	case "committed":
		return kernel.RecoveryCommitted, nil
	case "not_committed":
		return kernel.RecoveryNotCommitted, nil
	default:
		return kernel.RecoveryUnknown, nil
	}
}

func roleRetirementReceiptArguments(command identity.CommandID, scope SSOProviderDeletionRoleRetirementScope) []any {
	cascade, _ := base64.RawURLEncoding.Strict().DecodeString(string(scope.CascadeID))
	rawCommand, _ := base64.RawURLEncoding.Strict().DecodeString(string(command))
	return []any{string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), cascade,
		strconv.FormatUint(scope.CascadeGeneration, 10), strconv.FormatUint(scope.SourceGeneration, 10), strconv.FormatUint(scope.MappingVersion, 10),
		rawCommand, strconv.FormatUint(scope.ExpectedRevision, 10)}
}

const insertSSOProviderRoleRetirementReceiptSQL = `INSERT INTO organization.provider_role_retirement_receipts
(tenant_id,organization_id,provider_id,cascade_id,cascade_generation,source_generation,mapping_version,command_id,expected_revision,resulting_revision,retired_count,exhausted)
VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,$7::numeric,$8,$9::numeric,$10::numeric,$11,$12)`

const selectSSOProviderRoleRetirementReceiptSQL = `SELECT resulting_revision::text,retired_count,exhausted
FROM organization.provider_role_retirement_receipts WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
AND cascade_id=$4 AND cascade_generation=$5::numeric AND source_generation=$6::numeric AND mapping_version=$7::numeric
AND command_id=$8 AND expected_revision=$9::numeric`

const selectSSOProviderRoleRetirementCurrentSQL = `SELECT revision::text,exhausted
FROM organization.provider_role_retirements WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
AND cascade_id=$4 AND cascade_generation=$5::numeric AND source_generation=$6::numeric AND mapping_version=$7::numeric`

const selectSSOProviderRoleRetirementTerminalReceiptSQL = `SELECT r.command_id,r.expected_revision::text,r.resulting_revision::text,r.retired_count
FROM organization.provider_role_retirements c JOIN organization.provider_role_retirement_receipts r
ON r.tenant_id=c.tenant_id AND r.organization_id=c.organization_id AND r.provider_id=c.provider_id
AND r.resulting_revision=c.revision AND r.cascade_id=c.cascade_id AND r.cascade_generation=c.cascade_generation
AND r.source_generation=c.source_generation AND r.mapping_version=c.mapping_version
WHERE c.tenant_id=$1 AND c.organization_id=$2 AND c.provider_id=$3 AND c.cascade_id=$4
AND c.cascade_generation=$5::numeric AND c.source_generation=$6::numeric AND c.mapping_version=$7::numeric
AND c.exhausted AND r.exhausted`

const recoverSSOProviderRoleRetirementReceiptSQL = `SELECT CASE
 WHEN EXISTS(SELECT 1 FROM organization.provider_role_retirement_receipts
  WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND cascade_id=$4
  AND cascade_generation=$5::numeric AND source_generation=$6::numeric AND mapping_version=$7::numeric
  AND command_id=$8 AND expected_revision=$9::numeric) THEN 'committed'
 WHEN EXISTS(SELECT 1 FROM organization.provider_role_retirement_receipts WHERE tenant_id=$1 AND command_id=$8) THEN 'unknown'
 WHEN EXISTS(SELECT 1 FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
  AND deletion_cascade_id=$4 AND NOT active AND generation=$6::numeric AND mapping_version=$7::numeric)
 AND (EXISTS(SELECT 1 FROM organization.provider_role_retirements
  WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND cascade_id=$4
  AND cascade_generation=$5::numeric AND source_generation=$6::numeric AND mapping_version=$7::numeric
  AND revision=$9::numeric AND NOT exhausted)
  OR ($9::numeric=0 AND NOT EXISTS(SELECT 1 FROM organization.provider_role_retirements
   WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3))) THEN 'not_committed'
 ELSE 'unknown' END`
