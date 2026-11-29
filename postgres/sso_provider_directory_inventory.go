package postgres

import (
	"context"
	"encoding/base64"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDirectoryInventoryScope binds pending work to the exact deleted
// provider source. Generation and mapping versions are organization-owned
// facts; an SSO caller separately authorizes the live cascade.
type SSOProviderDirectoryInventoryScope struct {
	TenantID                         identity.TenantID
	OrganizationID, ProviderID       organization.ID
	CascadeID                        identity.CascadeID
	SourceGeneration, MappingVersion uint64
}

func (s SSOProviderDirectoryInventoryScope) valid() bool {
	_, err := identity.ParseCascadeID(string(s.CascadeID))
	return err == nil && scope(string(s.TenantID)) && scope(string(s.OrganizationID)) && scope(string(s.ProviderID)) &&
		s.SourceGeneration != 0 && s.MappingVersion != 0
}

// SSOProviderDirectoryMembershipInventoryTarget identifies one active retained
// grant, including the historical incarnation that owns it. It does not
// establish that the member is current or may be removed.
type SSOProviderDirectoryMembershipInventoryTarget struct {
	Source                 DirectoryMembershipSource
	MemberVersion, Version uint64
}

// SSOProviderDirectoryTeamInventoryTarget identifies one active retained team
// grant and its membership incarnation. It is not authorization to retire it.
type SSOProviderDirectoryTeamInventoryTarget struct {
	Scope                  DirectoryTeamGrantScope
	MemberVersion, Version uint64
}

// SSOProviderDirectoryInventoryPage is an observation of the active prefix,
// teams first. More indicates additional observed work beyond the requested
// batch. An empty page is only a candidate for protected exhaustion, not a
// checkpoint, a signed acknowledgement, or authority to finalize deletion.
type SSOProviderDirectoryInventoryPage struct {
	Teams       []SSOProviderDirectoryTeamInventoryTarget
	Memberships []SSOProviderDirectoryMembershipInventoryTarget
	More        bool
}

// ObserveSSOProviderDirectoryInventory lists at most limit (1 to 64) active
// grants of the exact tombstoned source. Install
// SSOProviderDirectoryInventoryMigrationSource before enabling this read.
// Keep it behind current native SSO authorization. This is a preparation read:
// a subsequent mutation or empty-tail acknowledgement must recheck authoritative
// state in the owning Work. Retiring an item removes it from the next active
// prefix without erasing its retained provenance or advancing a cursor.
func (r *Repository) ObserveSSOProviderDirectoryInventory(ctx context.Context, s SSOProviderDirectoryInventoryScope, limit uint16) (SSOProviderDirectoryInventoryPage, error) {
	var zero SSOProviderDirectoryInventoryPage
	if ctx == nil || r == nil || r.pool == nil || limit < 1 || limit > 64 || !s.valid() {
		return zero, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
	var present int
	if err := r.pool.Raw().QueryRow(ctx, selectProviderDirectoryInventorySourceSQL, string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), raw,
		strconv.FormatUint(s.SourceGeneration, 10), strconv.FormatUint(s.MappingVersion, 10)).Scan(&present); err != nil {
		return zero, storageError(ctx, err)
	}
	teams, err := r.observeProviderDirectoryTeams(ctx, s, int(limit)+1)
	if err != nil {
		return zero, err
	}
	if len(teams) > int(limit) {
		return SSOProviderDirectoryInventoryPage{Teams: teams[:limit:limit], More: true}, nil
	}
	remaining := int(limit) - len(teams)
	memberships, err := r.observeProviderDirectoryMemberships(ctx, s, remaining+1)
	if err != nil {
		return zero, err
	}
	more := len(memberships) > remaining
	if more {
		memberships = memberships[:remaining:remaining]
	}
	return SSOProviderDirectoryInventoryPage{Teams: teams, Memberships: memberships, More: more}, nil
}

func (r *Repository) observeProviderDirectoryMemberships(ctx context.Context, s SSOProviderDirectoryInventoryScope, limit int) ([]SSOProviderDirectoryMembershipInventoryTarget, error) {
	rows, err := r.pool.Raw().Query(ctx, selectProviderDirectoryMembershipInventorySQL, string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), limit)
	if err != nil {
		return nil, storageError(ctx, err)
	}
	defer rows.Close()
	var out []SSOProviderDirectoryMembershipInventoryTarget
	for rows.Next() {
		var user, member, connection, resource, version string
		if err := rows.Scan(&user, &member, &connection, &resource, &version); err != nil {
			return nil, storageError(ctx, err)
		}
		source := DirectoryMembershipSource{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID,
			UserID: identity.UserID(user), ConnectionID: organization.ID(connection), ResourceID: organization.ID(resource)}
		memberVersion, memberErr := positive(member)
		grantVersion, versionErr := positive(version)
		if !source.validate() || memberErr != nil || versionErr != nil || len(out) >= limit {
			return nil, organization.ErrUnavailable
		}
		out = append(out, SSOProviderDirectoryMembershipInventoryTarget{Source: source, MemberVersion: memberVersion, Version: grantVersion})
	}
	if err := rows.Err(); err != nil {
		return nil, storageError(ctx, err)
	}
	return out, nil
}

func (r *Repository) observeProviderDirectoryTeams(ctx context.Context, s SSOProviderDirectoryInventoryScope, limit int) ([]SSOProviderDirectoryTeamInventoryTarget, error) {
	rows, err := r.pool.Raw().Query(ctx, selectProviderDirectoryTeamInventorySQL, string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), limit)
	if err != nil {
		return nil, storageError(ctx, err)
	}
	defer rows.Close()
	var out []SSOProviderDirectoryTeamInventoryTarget
	for rows.Next() {
		var connection, group, team, user, version, member string
		if err := rows.Scan(&connection, &group, &team, &user, &version, &member); err != nil {
			return nil, storageError(ctx, err)
		}
		target := DirectoryTeamGrantScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID,
			ConnectionID: organization.ID(connection), GroupID: organization.ID(group), TeamID: organization.ID(team), UserID: identity.UserID(user)}
		memberVersion, memberErr := positive(member)
		grantVersion, versionErr := positive(version)
		if !target.validate() || memberErr != nil || versionErr != nil || len(out) >= limit {
			return nil, organization.ErrUnavailable
		}
		out = append(out, SSOProviderDirectoryTeamInventoryTarget{Scope: target, MemberVersion: memberVersion, Version: grantVersion})
	}
	if err := rows.Err(); err != nil {
		return nil, storageError(ctx, err)
	}
	return out, nil
}

const selectProviderDirectoryInventorySourceSQL = `SELECT 1 FROM organization.provider_role_sources
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
 AND NOT active AND deletion_cascade_id=$4 AND generation=$5::numeric AND mapping_version=$6::numeric`

const selectProviderDirectoryMembershipInventorySQL = `SELECT g.user_id,g.member_version::text,g.connection_id,g.resource_id,g.version::text
 FROM organization.directory_membership_grants g WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.provider_id=$3 AND g.active
 ORDER BY g.user_id,g.member_version,g.connection_id LIMIT $4`

const selectProviderDirectoryTeamInventorySQL = `SELECT connection_id,group_id,team_id,user_id,version::text,organization_member_version::text
 FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND active
 ORDER BY connection_id,group_id,team_id,user_id LIMIT $4`
