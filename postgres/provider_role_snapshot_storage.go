package postgres

import (
	"context"
	"encoding/json"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

const providerRoleSnapshotSetSQL = `SELECT organization_member_version::text,mapping_version::text,provider_generation::text,flow_started_at,
 evidence_kind,snapshot_contract_id,snapshot_policy_version::text,snapshot_at,assertion_issued_at,to_json(role_ids)::text
FROM organization.provider_role_grants WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND provider_id=$4`

func providerRoleSnapshotScopeArgs(scope organization.ProviderRoleGrantScope) []any {
	return []any{string(scope.TenantID), string(scope.OrganizationID), string(scope.UserID), string(scope.ProviderID)}
}

func scanOAuth2ProviderRoleSnapshot(rows providerRoleGrantRows, err error, scope organization.ProviderRoleGrantScope) (organization.OAuth2ProviderRoleGrantSet, uint64, bool, error) {
	if err != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, rows.Err()
	}
	input := organization.ProviderRoleGrantInput{Scope: scope}
	var member, mapping, generation, kind, roleJSON string
	var contract, policy *string
	var snapshot, assertion *time.Time
	if err := rows.Scan(&member, &mapping, &generation, &input.OriginalFlowStartedAt, &kind, &contract, &policy, &snapshot, &assertion, &roleJSON); err != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, err
	}
	if rows.Next() {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, err
	}
	if kind != "oauth2-provider-role-snapshot" {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, identity.ConflictError{}
	}
	if assertion != nil || contract == nil || policy == nil || snapshot == nil || len(roleJSON) > 32768 || json.Unmarshal([]byte(roleJSON), &input.RoleIDs) != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, identity.UnavailableError{}
	}
	policyVersion, err := positive(*policy)
	if err != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, err
	}
	evidence, err := organization.NewOAuth2ProviderRoleSnapshot(organization.OAuth2ProviderRoleSnapshotSpec{EndpointContractID: organization.ID(*contract), PolicyVersion: policyVersion, SnapshotAt: *snapshot})
	if err != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, identity.UnavailableError{}
	}
	input.TimeEvidence = evidence
	input.MemberVersion, err = positive(member)
	if err != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, err
	}
	input.MappingVersion, err = positive(mapping)
	if err != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, err
	}
	gen, err := positive(generation)
	if err != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, err
	}
	set, err := organization.NewOAuth2ProviderRoleGrantSet(input)
	if err != nil {
		return organization.OAuth2ProviderRoleGrantSet{}, 0, false, identity.UnavailableError{}
	}
	return set, gen, true, nil
}

const saveProviderRoleSnapshotSQL = `INSERT INTO organization.provider_role_grants AS old
(tenant_id,organization_id,user_id,provider_id,provider_generation,mapping_version,organization_member_version,flow_started_at,assertion_issued_at,role_ids,
 evidence_kind,snapshot_contract_id,snapshot_policy_version,snapshot_at)
VALUES($1,$2,$3,$4,$5::numeric,$6::numeric,$7::numeric,$8,NULL,ARRAY(SELECT value FROM jsonb_array_elements_text($9::jsonb)),
 'oauth2-provider-role-snapshot',$10,$11::numeric,$12)
ON CONFLICT(tenant_id,organization_id,user_id,provider_id) DO UPDATE SET
provider_generation=EXCLUDED.provider_generation,mapping_version=EXCLUDED.mapping_version,organization_member_version=EXCLUDED.organization_member_version,
flow_started_at=EXCLUDED.flow_started_at,role_ids=EXCLUDED.role_ids,snapshot_policy_version=EXCLUDED.snapshot_policy_version,snapshot_at=EXCLUDED.snapshot_at
WHERE old.evidence_kind=EXCLUDED.evidence_kind AND old.snapshot_contract_id=EXCLUDED.snapshot_contract_id AND old.assertion_issued_at IS NULL
AND old.snapshot_policy_version<=EXCLUDED.snapshot_policy_version AND old.snapshot_at<=EXCLUDED.snapshot_at
AND old.flow_started_at<EXCLUDED.flow_started_at AND old.provider_generation<=EXCLUDED.provider_generation
AND old.mapping_version<=EXCLUDED.mapping_version AND old.organization_member_version<=EXCLUDED.organization_member_version`

func providerRoleSnapshotSaveArgs(update *providerRoleGrantUpdateState, input organization.ProviderRoleGrantInput, roles string) ([]any, error) {
	evidence, ok := input.TimeEvidence.(organization.OAuth2ProviderRoleSnapshot)
	if !ok || !input.AssertedAt.IsZero() {
		return nil, organization.ErrInvalidInput
	}
	value, valid := evidence.Value()
	if !valid {
		return nil, organization.ErrInvalidInput
	}
	args := providerRoleSnapshotScopeArgs(input.Scope)
	return append(args, update.generation, input.MappingVersion, input.MemberVersion, input.OriginalFlowStartedAt, roles,
		string(value.EndpointContractID), value.PolicyVersion, value.SnapshotAt), nil
}

func saveOAuth2ProviderRoleSnapshot(ctx context.Context, w kernel.Work, update *providerRoleGrantUpdateState, input organization.ProviderRoleGrantInput, roles string) error {
	args, err := providerRoleSnapshotSaveArgs(update, input, roles)
	if err != nil {
		return err
	}
	n, err := w.Exec(ctx, saveProviderRoleSnapshotSQL, args...)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}
