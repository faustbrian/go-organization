//go:build integration

package postgres

import (
	"encoding/json"

	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// Test-only access to the exact production store statement and typed bindings;
// this does not expose or simulate a registered callback Work.
func OAuth2RoleSnapshotStoreStatement(update OAuth2ProviderRoleSnapshotUpdate) (string, []any, error) {
	if update.snapshot == nil {
		return "", nil, organization.ErrInvalidInput
	}
	input, _ := update.snapshot.grants.Value()
	roles, err := json.Marshal(input.RoleIDs)
	if err != nil {
		return "", nil, err
	}
	args, err := providerRoleSnapshotSaveArgs(update.snapshot, input, string(roles))
	return saveProviderRoleSnapshotSQL, args, err
}

func IssuerRoleGrantStoreStatement(update ProviderRoleGrantUpdate) (string, []any, error) {
	if update.state == nil {
		return "", nil, organization.ErrInvalidInput
	}
	input, _ := update.state.grants.Value()
	roles, err := json.Marshal(input.RoleIDs)
	if err != nil {
		return "", nil, err
	}
	args := providerRoleSnapshotScopeArgs(input.Scope)
	return saveIssuerProviderRoleGrantSQL, append(args, update.state.generation, input.MappingVersion, input.MemberVersion, input.OriginalFlowStartedAt, input.AssertedAt, string(roles)), nil
}

func OAuth2RoleSnapshotReadStatement() string   { return providerRoleSnapshotSetSQL }
func IssuerRoleGrantReadStatement() string      { return providerRoleGrantSetSQL }
func SharedProviderPermissionStatement() string { return effectiveProviderRolesSQL }

func DecodeOAuth2RoleSnapshotRows(rows pgx.Rows, err error, scope organization.ProviderRoleGrantScope) (organization.OAuth2ProviderRoleGrantSet, uint64, bool, error) {
	return scanOAuth2ProviderRoleSnapshot(rows, err, scope)
}
