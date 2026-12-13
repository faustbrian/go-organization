package postgres

import (
	"context"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// DirectoryTeamInventoryScope selects retained attribution for one exact live
// organization-owned provider source and connection. ConnectionID is only a
// nonempty scope: it does not prove that a live SCIM connection exists. The SSO
// owner must independently admit its caller and fence its source and connection.
type DirectoryTeamInventoryScope struct {
	TenantID                         identity.TenantID
	OrganizationID, ProviderID       organization.ID
	ConnectionID                     organization.ID
	SourceGeneration, MappingVersion uint64
}

func (s DirectoryTeamInventoryScope) valid() bool {
	return scope(string(s.TenantID)) && scope(string(s.OrganizationID)) && scope(string(s.ProviderID)) &&
		scope(string(s.ConnectionID)) && s.SourceGeneration != 0 && s.MappingVersion != 0
}

// DirectoryTeamInventoryEntry is one retained parent, including inactive and
// old-member-incarnation rows. Active, Version and MemberVersion are raw parent
// facts, not effective access. RetainedGrantVersion zero means there is no role
// attribution; otherwise Retained and RetainedBindingVersion are the exact
// historical child, which may differ from the parent and current live mapping.
type DirectoryTeamInventoryEntry struct {
	Scope                                        DirectoryTeamGrantScope
	Active                                       bool
	Version, MemberVersion                       uint64
	Retained                                     DirectoryTeamRoleSource
	RetainedGrantVersion, RetainedBindingVersion uint64
}

// DirectoryTeamInventory contains the whole bounded observation, ordered by
// group, team, then user. Complete false always has nil Entries; it is not a
// usable prefix. Complete true with no Entries means the admitted exact scope
// is empty. Neither state proves deprovisioning or authorizes a mutation.
type DirectoryTeamInventory struct {
	Entries  []DirectoryTeamInventoryEntry
	Complete bool
}

func (DirectoryTeamInventoryScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamInventoryScope(redacted)"))
}

func (DirectoryTeamInventoryEntry) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamInventoryEntry(redacted)"))
}

func (DirectoryTeamInventory) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamInventory(redacted)"))
}

func (DirectoryTeamInventoryScope) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func (DirectoryTeamInventoryEntry) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func (DirectoryTeamInventory) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// Match the existing bounded directory-role authority batch. Retained parents
// are admitted before child lookup, so over-budget sources expose no prefix.
const maximumDirectoryTeamInventory = 128

// ObserveDirectoryTeamInventory reads retained team parents and their optional
// exact role attribution in one primary snapshot, without locks or writes.
// limit must be 1..128. Over-budget scopes return incomplete with nil Entries,
// not an error. Missing, foreign, inactive, tombstoned or version-mismatched
// provider sources, and inactive organizations, return zero and ErrForbidden.
// Invalid input returns zero and ErrInvalidInput; cancellation and storage
// failure preserve zero output. Install the existing directory team grant,
// directory team role, provider role source and source-deletion migrations.
//
// This trusted native owner read authenticates no caller, retains no freshness
// or checkpoint and does not authorize, recompute grants, infer absence-based
// removal or finalize anything. Do not expose it directly as a transport route;
// later protected operations must recheck their current authoritative fences.
func (r *Repository) ObserveDirectoryTeamInventory(ctx context.Context, s DirectoryTeamInventoryScope, limit uint16) (DirectoryTeamInventory, error) {
	observed, err := r.observeDirectoryTeamInventory(ctx, s, limit, false)
	if err != nil || !observed.Complete {
		return DirectoryTeamInventory{}, err
	}
	result := DirectoryTeamInventory{Complete: true}
	for _, entry := range observed.Entries {
		result.Entries = append(result.Entries, entry.Parent)
	}
	return result, nil
}

func (r *Repository) observeDirectoryTeamInventory(ctx context.Context, s DirectoryTeamInventoryScope, limit uint16, members bool) (DirectoryTeamMemberInventory, error) {
	var zero DirectoryTeamMemberInventory
	if r == nil || r.pool == nil || ctx == nil || !s.valid() || limit < 1 || limit > maximumDirectoryTeamInventory {
		return zero, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	query := directoryTeamInventorySQL
	if members {
		query = directoryTeamMemberInventorySQL
	}
	rows, err := r.pool.Raw().Query(ctx, query,
		string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID),
		strconv.FormatUint(s.SourceGeneration, 10), strconv.FormatUint(s.MappingVersion, 10), int(limit))
	if err != nil {
		return zero, storageError(ctx, err)
	}
	defer rows.Close()
	result := DirectoryTeamMemberInventory{Complete: true}
	observed := false
	for rows.Next() {
		observed = true
		var source, overBudget, hasParent, hasRetained bool
		var group, team, user, parentVersion, memberVersion string
		var resource, role, grantVersion, bindingVersion, providerVersion, mappingVersion, connectionVersion string
		var entry DirectoryTeamInventoryEntry
		var hasMember bool
		var memberResource, memberProvider, memberMapping, memberConnection string
		destinations := []any{&source, &overBudget, &hasParent, &group, &team, &user, &entry.Active, &parentVersion, &memberVersion,
			&hasRetained, &resource, &role, &grantVersion, &bindingVersion, &providerVersion, &mappingVersion, &connectionVersion}
		if members {
			destinations = append(destinations, &hasMember, &memberResource, &memberProvider, &memberMapping, &memberConnection)
		}
		if err := rows.Scan(destinations...); err != nil {
			return zero, storageError(ctx, err)
		}
		if !source {
			return zero, organization.ErrForbidden
		}
		if overBudget {
			result = zero
			continue
		}
		if !hasParent {
			continue
		}
		entry.Scope = DirectoryTeamGrantScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID,
			ConnectionID: s.ConnectionID, GroupID: organization.ID(group), TeamID: organization.ID(team), UserID: identity.UserID(user)}
		if !entry.Scope.validate() || len(result.Entries) >= int(limit) || !result.Complete {
			return zero, organization.ErrUnavailable
		}
		entry.Version, err = positive(parentVersion)
		if err != nil {
			return zero, err
		}
		entry.MemberVersion, err = positive(memberVersion)
		if err != nil {
			return zero, err
		}
		if hasRetained {
			if !scope(resource) || !scope(role) {
				return zero, organization.ErrUnavailable
			}
			entry.Retained = DirectoryTeamRoleSource{Scope: entry.Scope, MemberResourceID: organization.ID(resource), RoleID: organization.ID(role)}
			for _, version := range []struct {
				raw    string
				target *uint64
			}{
				{grantVersion, &entry.RetainedGrantVersion}, {bindingVersion, &entry.RetainedBindingVersion},
				{providerVersion, &entry.Retained.ProviderVersion}, {mappingVersion, &entry.Retained.MappingVersion},
				{connectionVersion, &entry.Retained.ConnectionVersion},
			} {
				*version.target, err = positive(version.raw)
				if err != nil {
					return zero, err
				}
			}
		}
		memberEntry := DirectoryTeamMemberInventoryEntry{Parent: entry}
		if hasMember {
			memberEntry.Source = DirectoryTeamMemberSource{Scope: entry.Scope, MemberResourceID: organization.ID(memberResource)}
			for _, version := range []struct {
				raw    string
				target *uint64
			}{
				{memberProvider, &memberEntry.Source.ProviderVersion}, {memberMapping, &memberEntry.Source.MappingVersion},
				{memberConnection, &memberEntry.Source.ConnectionVersion},
			} {
				*version.target, err = positive(version.raw)
				if err != nil {
					return zero, err
				}
			}
			if !memberEntry.Source.valid() {
				return zero, organization.ErrUnavailable
			}
		}
		result.Entries = append(result.Entries, memberEntry)
	}
	if err := rows.Err(); err != nil {
		return zero, storageError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !observed {
		return zero, organization.ErrUnavailable
	}
	return result, nil
}

// The parent PK supplies the exact source prefix and stable ordering. Bound
// retained parents before the full role PK lookup; neither current member/team
// state nor active-only filtering may erase historical attribution.
const directoryTeamInventorySQL = `WITH source AS MATERIALIZED (
 SELECT s.tenant_id,s.organization_id,s.provider_id
 FROM organization.organizations o
 JOIN organization.provider_role_sources s USING(tenant_id,organization_id)
 WHERE o.tenant_id=$1 AND o.organization_id=$2 AND o.state='active'
 AND s.provider_id=$3 AND s.active AND s.generation=$5::numeric AND s.mapping_version=$6::numeric
 AND s.deletion_cascade_id IS NULL
), parents AS MATERIALIZED (
 SELECT g.* FROM organization.directory_team_grants g
 WHERE EXISTS(SELECT 1 FROM source)
 AND g.tenant_id=$1::identity.directory_id AND g.organization_id=$2::identity.directory_id
 AND g.provider_id=$3::identity.directory_id AND g.connection_id=$4::identity.directory_id
 ORDER BY g.group_id,g.team_id,g.user_id LIMIT ($7::integer+1)
), admitted AS MATERIALIZED (
 SELECT * FROM parents WHERE (SELECT count(*) FROM parents)<=$7::integer
)
SELECT EXISTS(SELECT 1 FROM source),(SELECT count(*) FROM parents)>$7::integer,p.user_id IS NOT NULL,
 coalesce(p.group_id::text,''),coalesce(p.team_id::text,''),coalesce(p.user_id::text,''),coalesce(p.active,false),
 coalesce(p.version::text,''),coalesce(p.organization_member_version::text,''),d.user_id IS NOT NULL,
 coalesce(d.member_resource_id::text,''),coalesce(d.role_id::text,''),coalesce(d.grant_version::text,''),coalesce(d.binding_version::text,''),
 coalesce(d.provider_version::text,''),coalesce(d.mapping_version::text,''),coalesce(d.connection_version::text,'')
FROM (SELECT 1) observation
LEFT JOIN admitted p ON true
LEFT JOIN LATERAL (
 SELECT * FROM organization.directory_team_role_grants d
 WHERE p.user_id IS NOT NULL AND d.tenant_id=p.tenant_id AND d.organization_id=p.organization_id AND d.user_id=p.user_id AND d.provider_id=p.provider_id
 AND d.connection_id=p.connection_id AND d.group_id=p.group_id AND d.team_id=p.team_id
 LIMIT 1
) d ON true
ORDER BY p.group_id,p.team_id,p.user_id`
