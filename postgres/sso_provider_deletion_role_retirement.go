package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDeletionRoleRetirementScope selects the admitted permanent source
// tombstone and the expected organization-owned progress revision. Revision zero
// starts retirement. The SSO owner must prove the current provider cascade
// generation, authenticated operator and deletion policy; this value grants none
// of those. SourceGeneration is the deleted provider's successor generation,
// not the cascade generation. Zero identities and versions are invalid.
type SSOProviderDeletionRoleRetirementScope struct {
	// TenantID is the organization and command's tenant.
	TenantID identity.TenantID
	// OrganizationID is the owning organization in that tenant.
	OrganizationID organization.ID
	// ProviderID is the exact provider source to retire.
	ProviderID organization.ID
	// CascadeID identifies the original admitted deletion.
	CascadeID identity.CascadeID
	// CascadeGeneration identifies the frozen consumer generation.
	CascadeGeneration uint64
	// SourceGeneration is the exact inactive role source successor.
	SourceGeneration uint64
	// MappingVersion is the retained provider-role mapping version.
	MappingVersion uint64
	// ExpectedRevision is the owner-held checkpoint revision, or zero to start.
	ExpectedRevision uint64
}

// SSOProviderDeletionRoleRetirementResult describes local retained-link cleanup
// only. Exhausted is not a signed consumer acknowledgement or provider deletion.
// Recover the invoking command through its original coordinator before resuming
// after an unknown commit; never infer noncommit from a revision conflict.
type SSOProviderDeletionRoleRetirementResult struct {
	// Revision is the resulting native checkpoint version.
	Revision uint64
	// Retired counts links marked by this batch.
	Retired uint16
	// Exhausted means no source links remain after this checkpoint.
	Exhausted bool
}

// SSOProviderDeletionRoleRetirementOperation is the exact SSO-owned native
// operation. RecordID is the cascade ID; the operator is the command subject.
func SSOProviderDeletionRoleRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.organization-role-retire",
		SchemaID: "sso-provider-deletion-organization-role-retirement-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOProviderDeletionRoleRetirementDescriptor identifies the provider owner that
// must fence current deletion authority before mutation and again at commit.
func SSOProviderDeletionRoleRetirementDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-organization-role-retirement", Version: 1}
}

// Transition returns the local checkpoint successor, not enterprise-provider
// terminalization. Invalid scope returns a zero plan.
func (s SSOProviderDeletionRoleRetirementScope) Transition() kernel.LifecyclePlan {
	if !s.valid() {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "organization.provider_role_links.retired.v1", BeforeVersion: s.ExpectedRevision, AfterVersion: s.ExpectedRevision + 1}
}

func (s SSOProviderDeletionRoleRetirementScope) valid() bool {
	_, err := identity.ParseCascadeID(string(s.CascadeID))
	return err == nil && scopeID(string(s.TenantID)) && scopeID(string(s.OrganizationID)) && scopeID(string(s.ProviderID)) &&
		s.CascadeGeneration > 0 && s.SourceGeneration > 0 && s.MappingVersion > 0 && s.ExpectedRevision < math.MaxUint64
}

// Fields binds all source and checkpoint dimensions to the immutable command.
// Other native session fields may coexist; changing a bound value is rejected.
func (s SSOProviderDeletionRoleRetirementScope) Fields() ([]identity.FeatureField, error) {
	if !s.valid() {
		return nil, organization.ErrInvalidInput
	}
	return []identity.FeatureField{
		{Name: "provider.role-retirement-tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.TenantID)}},
		{Name: "provider.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.OrganizationID)}},
		{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.ProviderID)}},
		{Name: "provider.deletion-cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.CascadeID)}},
		{Name: "provider.deletion-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.CascadeGeneration}},
		{Name: "provider.role-source-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.SourceGeneration}},
		{Name: "provider.role-mapping-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.MappingVersion}},
		{Name: "provider.role-retirement-revision", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.ExpectedRevision}},
	}, nil
}

func matchesSSOProviderRoleRetirementCommand(command identity.Command, scope SSOProviderDeletionRoleRetirementScope) bool {
	want, err := scope.Fields()
	spec, ok := command.Feature()
	if err != nil || !ok || !reflect.DeepEqual(spec.Operation, SSOProviderDeletionRoleRetirementOperation()) ||
		spec.Binding.TenantID != scope.TenantID || spec.Binding.RecordID != string(scope.CascadeID) ||
		spec.Binding.ActorKind != authorization.SubjectUser || spec.Binding.ActorID != identity.ActorID(spec.Binding.UserID) {
		return false
	}
	for _, field := range want {
		found := false
		for _, actual := range spec.Fields {
			if actual.Name == field.Name {
				if found || !reflect.DeepEqual(actual.Value, field.Value) {
					return false
				}
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// RetireSSOProviderRoleLinks marks at most 64 exact provider-derived links,
// including empty-role links, while preserving their historical role sets.
// Install all SSOProviderDeletionRoleRetirementMigrationSource steps first.
// Invoke after native identity/session locks and current SSO deletion admission,
// before the SSO owner's final provider/cascade/hold/policy fence. The current
// actual-member observation is fenced here without renewing its freshness.
// A legal hold permits this non-erasing retirement, never hard deletion.
//
// The caller lends its command-bound Work and must abort it on any error. No
// transaction, command journal, session, callback or consumer acknowledgement is
// created here. Markers and owner checkpoint CAS commit or roll back together;
// an exact full page needs a later empty batch to prove exhaustion. Concurrent
// batches serialize on the source and checkpoint. The source cannot reactivate,
// accept new links or permit reattachment after deletion admission.
func (r *Repository) RetireSSOProviderRoleLinks(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor,
	command identity.Command, s SSOProviderDeletionRoleRetirementScope, current organization.CredentialAuthorityObservation,
) (SSOProviderDeletionRoleRetirementResult, error) {
	var zero SSOProviderDeletionRoleRetirementResult
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() {
		return zero, organization.ErrInvalidInput
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	binding, registered, lifecycle, err := w.FeatureScope(owner)
	if err != nil || registered.Contributor != SSOProviderDeletionRoleRetirementDescriptor() ||
		!reflect.DeepEqual(registered.Operation, SSOProviderDeletionRoleRetirementOperation()) || lifecycle != s.Transition() ||
		!matchesSSOProviderRoleRetirementCommand(command, s) || binding.TenantID != s.TenantID ||
		current.TenantID != s.TenantID || current.OrganizationID != s.OrganizationID || current.Actor.UserID == "" ||
		identity.ActorID(current.Actor.UserID) != binding.ActorID {
		return zero, identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	if err := r.RequireCredentialAuthority(ctx, w, owner, current); err != nil {
		return zero, err
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
	args := []any{string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), raw,
		strconv.FormatUint(s.CascadeGeneration, 10), strconv.FormatUint(s.SourceGeneration, 10), strconv.FormatUint(s.MappingVersion, 10)}
	var generation string
	rows, err := w.Query(ctx, lockSSOProviderRoleRetirementSourceSQL, args[:4]...)
	var mapping string
	if err := one(rows, err, &generation, &mapping); err != nil {
		return zero, err
	}
	if generation != args[5] || mapping != args[6] {
		return zero, identity.ForbiddenError{}
	}
	if _, err := w.Exec(ctx, createSSOProviderRoleRetirementCheckpointSQL, args...); err != nil {
		return zero, err
	}
	var revision, after string
	var exhausted bool
	rows, err = w.Query(ctx, lockSSOProviderRoleRetirementCheckpointSQL, args...)
	if err := one(rows, err, &revision, &after, &exhausted); err != nil {
		return zero, err
	}
	if revision != strconv.FormatUint(s.ExpectedRevision, 10) || exhausted {
		return zero, identity.ConflictError{}
	}
	return retireSSOProviderRolePage(ctx, w, s, args, after)
}

func retireSSOProviderRolePage(ctx context.Context, w kernel.Work, s SSOProviderDeletionRoleRetirementScope, args []any, after string) (SSOProviderDeletionRoleRetirementResult, error) {
	var zero SSOProviderDeletionRoleRetirementResult
	pageArgs := append(append([]any{}, args[:3]...), after)
	rows, err := w.Query(ctx, selectSSOProviderRoleRetirementPageSQL, pageArgs...)
	if err != nil {
		return zero, err
	}
	users := make([]string, 0, 64)
	for rows.Next() {
		var user string
		if err := rows.Scan(&user); err != nil {
			rows.Close()
			return zero, err
		}
		if len(users) == 64 || !scopeID(user) || user <= after {
			rows.Close()
			return zero, identity.UnavailableError{}
		}
		users = append(users, user)
		after = user
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return zero, err
	}
	if len(users) != 0 {
		// Work accepts only scalar parameters, not driver-native arrays. Use the
		// same bounded JSON scalar representation as the provider grant writer.
		encodedUsers, err := json.Marshal(users)
		if err != nil {
			return zero, identity.UnavailableError{}
		}
		mutation := append(append([]any{}, args[:4]...), string(encodedUsers))
		n, err := w.Exec(ctx, retireSSOProviderRoleLinksSQL, mutation...)
		if err != nil {
			return zero, err
		}
		if n != int64(len(users)) {
			return zero, identity.ConflictError{}
		}
	}
	exhausted := len(users) < 64
	checkpoint := append(append([]any{}, args...), strconv.FormatUint(s.ExpectedRevision, 10), after, exhausted)
	n, err := w.Exec(ctx, advanceSSOProviderRoleRetirementCheckpointSQL, checkpoint...)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	retired := len(users)
	if retired > 64 {
		return zero, identity.UnavailableError{}
	}
	return SSOProviderDeletionRoleRetirementResult{Revision: s.ExpectedRevision + 1, Retired: uint16(retired), Exhausted: exhausted}, nil
}

const lockSSOProviderRoleRetirementSourceSQL = `SELECT generation::text,mapping_version::text
FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
AND deletion_cascade_id=$4 AND NOT active
AND EXISTS(SELECT 1 FROM pg_catalog.pg_index WHERE indexrelid=pg_catalog.to_regclass('organization.organization_provider_role_retirement_inventory')
 AND indrelid='organization.provider_role_grants'::regclass AND indisvalid AND indisready) FOR SHARE`

const createSSOProviderRoleRetirementCheckpointSQL = `INSERT INTO organization.provider_role_retirements
(tenant_id,organization_id,provider_id,cascade_id,cascade_generation,source_generation,mapping_version)
VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,$7::numeric) ON CONFLICT(tenant_id,organization_id,provider_id) DO NOTHING`

const lockSSOProviderRoleRetirementCheckpointSQL = `SELECT revision::text,after_user_id,exhausted
FROM organization.provider_role_retirements WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
AND cascade_id=$4 AND cascade_generation=$5::numeric AND source_generation=$6::numeric AND mapping_version=$7::numeric FOR UPDATE`

const selectSSOProviderRoleRetirementPageSQL = `SELECT user_id FROM organization.provider_role_grants
WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND user_id COLLATE "C">$4 COLLATE "C"
ORDER BY user_id COLLATE "C" LIMIT 64 FOR UPDATE`

const retireSSOProviderRoleLinksSQL = `UPDATE organization.provider_role_grants SET retired_deletion_cascade_id=$4
WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
AND user_id IN(SELECT value FROM jsonb_array_elements_text($5::jsonb)) AND retired_deletion_cascade_id IS NULL`

const advanceSSOProviderRoleRetirementCheckpointSQL = `UPDATE organization.provider_role_retirements
SET revision=revision+1,after_user_id=$9,exhausted=$10 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
AND cascade_id=$4 AND cascade_generation=$5::numeric AND source_generation=$6::numeric AND mapping_version=$7::numeric
AND revision=$8::numeric AND NOT exhausted`
