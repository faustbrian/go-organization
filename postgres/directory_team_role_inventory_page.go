package postgres

import (
	"context"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// DirectoryTeamRoleInventoryCursor is an in-process parent position bound to
// one exact source scope, generation and mapping. Its zero value starts a read.
// It is not a checkpoint, authority, freshness proof or cross-page snapshot.
type DirectoryTeamRoleInventoryCursor struct {
	source      DirectoryTeamInventoryScope
	group, team organization.ID
	user        identity.UserID
}

// DirectoryTeamRoleInventoryPage contains at most the requested number of
// retained parents in group/team/user order and their optional historical role
// attribution. More means this statement observed an additional parent; only
// then is Next nonzero. Pages are independent contemporary observations, not
// a complete snapshot or authority to infer absence or remove a contribution.
type DirectoryTeamRoleInventoryPage struct {
	Entries []DirectoryTeamInventoryEntry
	Next    DirectoryTeamRoleInventoryCursor
	More    bool
}

func (c DirectoryTeamRoleInventoryCursor) validFor(s DirectoryTeamInventoryScope) bool {
	if c == (DirectoryTeamRoleInventoryCursor{}) {
		return true
	}
	return c.source == s && s.valid() && scope(string(c.group)) && scope(string(c.team)) && scope(string(c.user))
}

func (DirectoryTeamRoleInventoryCursor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamRoleInventoryCursor(redacted)"))
}

func (DirectoryTeamRoleInventoryPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamRoleInventoryPage(redacted)"))
}

func (DirectoryTeamRoleInventoryCursor) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func (DirectoryTeamRoleInventoryPage) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// ObserveDirectoryTeamRoleInventoryPage reads retained parents and their optional
// historical role attribution in one bounded primary statement. All parents
// count, including inactive and legacy rows without a role. limit is 1..128;
// after must be zero or a continuation from the exact scope, generation and
// mapping. Invalid input returns ErrInvalidInput; missing, inactive, deleted or
// mismatched current provider source or inactive organization returns ErrForbidden.
// Cancellation and storage failure preserve zero output.
//
// Install the same role-only histories as ObserveDirectoryTeamInventory. No
// ordinary member provenance history is needed. This trusted native owner read
// authenticates no caller, establishes no connection existence, retains no
// freshness and grants no mutation authority. Each page is an independent
// contemporary observation; insertions behind the cursor may be missed. Neither
// More=false nor an empty page proves convergence, absence or deprovisioning.
func (r *Repository) ObserveDirectoryTeamRoleInventoryPage(ctx context.Context, s DirectoryTeamInventoryScope, after DirectoryTeamRoleInventoryCursor, limit uint16) (DirectoryTeamRoleInventoryPage, error) {
	var zero DirectoryTeamRoleInventoryPage
	if r == nil || r.pool == nil || ctx == nil || !s.valid() || !after.validFor(s) || limit < 1 || limit > maximumDirectoryTeamInventory {
		return zero, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	rows, err := r.pool.Raw().Query(ctx, directoryTeamRoleInventoryPageSQL,
		string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID),
		strconv.FormatUint(s.SourceGeneration, 10), strconv.FormatUint(s.MappingVersion, 10), int(limit),
		string(after.group), string(after.team), string(after.user))
	if err != nil {
		return zero, storageError(ctx, err)
	}
	defer rows.Close()
	var result DirectoryTeamRoleInventoryPage
	observed := false
	for rows.Next() {
		observed = true
		var admitted, hasParent, hasRole bool
		var group, team, user, parentVersion, memberVersion string
		var resource, role, grantVersion, bindingVersion, providerVersion, mappingVersion, connectionVersion string
		var entry DirectoryTeamInventoryEntry
		if err := rows.Scan(&admitted, &result.More, &hasParent,
			&group, &team, &user, &entry.Active, &parentVersion, &memberVersion,
			&hasRole, &resource, &role, &grantVersion, &bindingVersion, &providerVersion, &mappingVersion, &connectionVersion); err != nil {
			return zero, storageError(ctx, err)
		}
		if !admitted {
			return zero, organization.ErrForbidden
		}
		if !hasParent {
			continue
		}
		entry.Scope = DirectoryTeamGrantScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID,
			ConnectionID: s.ConnectionID, GroupID: organization.ID(group), TeamID: organization.ID(team), UserID: identity.UserID(user)}
		if !entry.Scope.validate() || len(result.Entries) >= int(limit) {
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
		if hasRole {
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
		result.Entries = append(result.Entries, entry)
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
	if result.More {
		if len(result.Entries) != int(limit) {
			return zero, organization.ErrUnavailable
		}
		last := result.Entries[len(result.Entries)-1].Scope
		result.Next = DirectoryTeamRoleInventoryCursor{source: s, group: last.GroupID, team: last.TeamID, user: last.UserID}
	}
	return result, nil
}

// Match the whole role inventory's source guard and the parent's primary-key
// order. identity.directory_id has C collation; text cursor parameters permit
// the empty starting position without an invalid empty domain value. Bound all
// parents before the exact role probe; raw historical epochs are not authority.
const directoryTeamRoleInventoryPageSQL = `WITH source AS MATERIALIZED (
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
 AND (g.group_id,g.team_id,g.user_id)>($8::text COLLATE "C",$9::text COLLATE "C",$10::text COLLATE "C")
 ORDER BY g.group_id,g.team_id,g.user_id LIMIT ($7::integer+1)
), page AS MATERIALIZED (
 SELECT * FROM parents ORDER BY group_id,team_id,user_id LIMIT $7::integer
)
SELECT EXISTS(SELECT 1 FROM source),(SELECT count(*) FROM parents)>$7::integer,p.user_id IS NOT NULL,
 coalesce(p.group_id::text,''),coalesce(p.team_id::text,''),coalesce(p.user_id::text,''),coalesce(p.active,false),
 coalesce(p.version::text,''),coalesce(p.organization_member_version::text,''),d.user_id IS NOT NULL,
 coalesce(d.member_resource_id::text,''),coalesce(d.role_id::text,''),coalesce(d.grant_version::text,''),coalesce(d.binding_version::text,''),
 coalesce(d.provider_version::text,''),coalesce(d.mapping_version::text,''),coalesce(d.connection_version::text,'')
FROM (SELECT 1) observation
LEFT JOIN page p ON true
LEFT JOIN LATERAL (
 SELECT * FROM organization.directory_team_role_grants d
 WHERE p.user_id IS NOT NULL AND d.tenant_id=p.tenant_id AND d.organization_id=p.organization_id AND d.user_id=p.user_id AND d.provider_id=p.provider_id
 AND d.connection_id=p.connection_id AND d.group_id=p.group_id AND d.team_id=p.team_id
 LIMIT 1
) d ON true
ORDER BY p.group_id,p.team_id,p.user_id`
