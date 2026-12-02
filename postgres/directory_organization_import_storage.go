package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// directoryOrganizationOwner checks the existing organization lifecycle and
// the independent human owner under the retained tenant writer lock. Local
// archival belongs to the existing lifecycle command, never this snapshot.
func directoryOrganizationOwner(ctx context.Context, w kernel.Work, snapshot organization.DirectoryOrganizationImportSnapshot, expected organization.Member, localVersion uint64) error {
	if localVersion == 0 || !expected.Active || expected.Role != organization.RoleOwner ||
		expected.TenantID != snapshot.TenantID || expected.OrganizationID != snapshot.OrganizationID ||
		expected.Version == 0 || expected.AuthorizationVersion == 0 {
		return identity.ForbiddenError{}
	}
	var version, status string
	rows, err := w.Query(ctx, `SELECT version::text,state FROM organization.organizations
WHERE tenant_id=$1 AND organization_id=$2 FOR UPDATE`, string(snapshot.TenantID), string(snapshot.OrganizationID))
	if err = one(rows, err, &version, &status); err != nil {
		return err
	}
	if version != strconv.FormatUint(localVersion, 10) {
		return identity.ConflictError{}
	}
	if snapshot.State == organization.DirectoryOrganizationSourcePresent && status != "active" ||
		snapshot.State == organization.DirectoryOrganizationSourceTombstone && status != "archived" && status != "deleted" {
		return identity.ForbiddenError{}
	}
	current, err := readMember(ctx, w, snapshot.TenantID, snapshot.OrganizationID, expected.UserID)
	if err != nil {
		return err
	}
	if current != expected {
		return identity.ForbiddenError{}
	}
	scope, err := OrganizationAuthorityScope(snapshot.TenantID, snapshot.OrganizationID, expected.UserID)
	if err != nil {
		return identity.ForbiddenError{}
	}
	return authorityError(authority.RequireAuthority(ctx, w, scope, expected.AuthorizationVersion, time.Minute))
}

// Source mapping writes must run after the native organization tenant lock
// and the exact local ownership/lifecycle check. This storage does not create
// an organization, admit an owner, or change any local version or status.
func applyDirectoryOrganizationMapping(ctx context.Context, w kernel.Work, incoming organization.DirectoryOrganizationImportSnapshot) (organization.DirectoryOrganizationImportDisposition, error) {
	if incoming.Validate() != nil {
		return 0, identity.InvalidInputError{Field: "directory_organization_import"}
	}
	tenant, source, external := string(incoming.TenantID), string(incoming.SourceID), string(incoming.ExternalID)
	rows, err := w.Query(ctx, `SELECT organization_id::text,source_version::text,source_state
FROM organization.directory_organization_imports
WHERE tenant_id=$1 AND source_id=$2 AND external_id=$3 FOR UPDATE`, tenant, source, external)
	if err != nil {
		return 0, err
	}
	current, err := directoryOrganizationMapping(rows, incoming)
	if err != nil {
		return 0, err
	}
	disposition, err := organization.PlanDirectoryOrganizationImport(current, incoming)
	if err != nil {
		if errors.Is(err, organization.ErrDirectoryOrganizationImportConflict) ||
			errors.Is(err, organization.ErrDirectoryOrganizationImportStale) ||
			errors.Is(err, organization.ErrDirectoryOrganizationImportTerminal) {
			// The coordinator only terminalizes its redacted native error classes.
			return 0, identity.ConflictError{}
		}
		return 0, identity.UnavailableError{}
	}
	version, state := strconv.FormatUint(incoming.SourceVersion, 10), int16(incoming.State)
	var affected int64
	switch disposition {
	case organization.DirectoryOrganizationImportUnchanged:
		return disposition, nil
	case organization.DirectoryOrganizationImportInsert:
		affected, err = w.Exec(ctx, `INSERT INTO organization.directory_organization_imports
(tenant_id,source_id,external_id,organization_id,source_version,source_state)
VALUES($1,$2,$3,$4,$5::text::numeric,$6) ON CONFLICT DO NOTHING`,
			tenant, source, external, string(incoming.OrganizationID), version, state)
		if err == nil && affected != 1 {
			// Preserve reverse uniqueness without disclosing the other source.
			return 0, identity.ConflictError{}
		}
	case organization.DirectoryOrganizationImportAdvance:
		affected, err = w.Exec(ctx, `UPDATE organization.directory_organization_imports
SET source_version=$4::text::numeric,source_state=$5
WHERE tenant_id=$1 AND source_id=$2 AND external_id=$3`, tenant, source, external, version, state)
		if err == nil && affected != 1 {
			return 0, identity.UnavailableError{}
		}
	default:
		return 0, identity.UnavailableError{}
	}
	if err != nil {
		return 0, err
	}
	return disposition, nil
}

func directoryOrganizationMapping(rows *kernel.WorkRows, scope organization.DirectoryOrganizationImportSnapshot) (*organization.DirectoryOrganizationImportSnapshot, error) {
	defer rows.Close()
	if !rows.Next() {
		return nil, rows.Err()
	}
	var organizationID, version string
	var state int16
	if err := rows.Scan(&organizationID, &version, &state); err != nil {
		return nil, err
	}
	if rows.Next() {
		return nil, identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	observed, err := positive(version)
	if err != nil || state < 1 || state > 2 {
		return nil, identity.UnavailableError{}
	}
	scope.OrganizationID = organization.ID(organizationID)
	scope.SourceVersion = observed
	scope.State = organization.DirectoryOrganizationSourceState(state)
	if scope.Validate() != nil {
		return nil, identity.UnavailableError{}
	}
	return &scope, nil
}
