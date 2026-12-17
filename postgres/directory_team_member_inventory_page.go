package postgres

import (
	"context"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// DirectoryTeamMemberInventoryCursor is an in-process continuation at a retained
// parent key, bound to the exact source scope, generation and mapping. Its zero
// value starts a read. A page initially publishes a nonzero continuation. Explicit
// Export/RestoreDirectoryTeamMemberInventoryCursor supports trusted sealed
// custody across restart; default JSON remains forbidden. Neither form confers
// authority, freshness proof or a cross-page snapshot.
type DirectoryTeamMemberInventoryCursor struct {
	source      DirectoryTeamInventoryScope
	group, team organization.ID
	user        identity.UserID
}

func (c DirectoryTeamMemberInventoryCursor) validFor(s DirectoryTeamInventoryScope) bool {
	if c == (DirectoryTeamMemberInventoryCursor{}) {
		return true
	}
	return c.source == s && s.valid() && scope(string(c.group)) && scope(string(c.team)) && scope(string(c.user))
}

// DirectoryTeamMemberInventoryPage contains at most the requested number of
// retained parents in group/team/user order, with the same historical role and
// exact-epoch member attribution as DirectoryTeamMemberInventory. More means
// this statement observed an additional parent; only then is Next nonzero.
// Each page observes current state independently: insertions behind the cursor
// can be missed and mutations can change later pages. Neither More=false nor an
// empty page establishes a complete snapshot or authorizes absence-based removal.
type DirectoryTeamMemberInventoryPage struct {
	Entries []DirectoryTeamMemberInventoryEntry
	Next    DirectoryTeamMemberInventoryCursor
	More    bool
}

func (DirectoryTeamMemberInventoryCursor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamMemberInventoryCursor(redacted)"))
}

func (DirectoryTeamMemberInventoryPage) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamMemberInventoryPage(redacted)"))
}

func (DirectoryTeamMemberInventoryCursor) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func (DirectoryTeamMemberInventoryPage) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// ObserveDirectoryTeamMemberInventoryPage is a trusted native owner read of
// retained parent/member/role attribution in one bounded primary statement.
// limit is 1..128; after must be zero or a continuation from the exact scope,
// including generation and mapping. Invalid inputs return ErrInvalidInput;
// denied current source/organization authority returns ErrForbidden. All errors
// return zero output. Install the same migrations as the whole member inventory.
//
// No caller is authenticated, connection existence established, grants changed
// or freshness retained. Protected mutations must independently recheck their
// current authority. The incumbent whole-observation no-prefix API is unchanged.
func (r *Repository) ObserveDirectoryTeamMemberInventoryPage(ctx context.Context, s DirectoryTeamInventoryScope, after DirectoryTeamMemberInventoryCursor, limit uint16) (DirectoryTeamMemberInventoryPage, error) {
	var zero DirectoryTeamMemberInventoryPage
	if r == nil || r.pool == nil || ctx == nil || !s.valid() || !after.validFor(s) || limit < 1 || limit > maximumDirectoryTeamInventory {
		return zero, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	rows, err := r.pool.Raw().Query(ctx, directoryTeamMemberInventoryPageSQL,
		string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID),
		strconv.FormatUint(s.SourceGeneration, 10), strconv.FormatUint(s.MappingVersion, 10), int(limit),
		string(after.group), string(after.team), string(after.user))
	if err != nil {
		return zero, storageError(ctx, err)
	}
	defer rows.Close()
	var result DirectoryTeamMemberInventoryPage
	observed := false
	for rows.Next() {
		observed = true
		var admitted, hasParent, hasRole, hasMember bool
		var group, team, user, parentVersion, memberVersion string
		var resource, role, grantVersion, bindingVersion, providerVersion, mappingVersion, connectionVersion string
		var memberResource, memberProvider, memberMapping, memberConnection string
		var entry DirectoryTeamMemberInventoryEntry
		if err := rows.Scan(&admitted, &result.More, &hasParent,
			&group, &team, &user, &entry.Parent.Active, &parentVersion, &memberVersion,
			&hasRole, &resource, &role, &grantVersion, &bindingVersion, &providerVersion, &mappingVersion, &connectionVersion,
			&hasMember, &memberResource, &memberProvider, &memberMapping, &memberConnection); err != nil {
			return zero, storageError(ctx, err)
		}
		if !admitted {
			return zero, organization.ErrForbidden
		}
		if !hasParent {
			continue
		}
		entry.Parent.Scope = DirectoryTeamGrantScope{TenantID: s.TenantID, OrganizationID: s.OrganizationID, ProviderID: s.ProviderID,
			ConnectionID: s.ConnectionID, GroupID: organization.ID(group), TeamID: organization.ID(team), UserID: identity.UserID(user)}
		if !entry.Parent.Scope.validate() || len(result.Entries) >= int(limit) {
			return zero, organization.ErrUnavailable
		}
		entry.Parent.Version, err = positive(parentVersion)
		if err != nil {
			return zero, err
		}
		entry.Parent.MemberVersion, err = positive(memberVersion)
		if err != nil {
			return zero, err
		}
		if hasRole {
			if !scope(resource) || !scope(role) {
				return zero, organization.ErrUnavailable
			}
			entry.Parent.Retained = DirectoryTeamRoleSource{Scope: entry.Parent.Scope, MemberResourceID: organization.ID(resource), RoleID: organization.ID(role)}
			for _, version := range []struct {
				raw    string
				target *uint64
			}{
				{grantVersion, &entry.Parent.RetainedGrantVersion}, {bindingVersion, &entry.Parent.RetainedBindingVersion},
				{providerVersion, &entry.Parent.Retained.ProviderVersion}, {mappingVersion, &entry.Parent.Retained.MappingVersion},
				{connectionVersion, &entry.Parent.Retained.ConnectionVersion},
			} {
				*version.target, err = positive(version.raw)
				if err != nil {
					return zero, err
				}
			}
		}
		if hasMember {
			entry.Source = DirectoryTeamMemberSource{Scope: entry.Parent.Scope, MemberResourceID: organization.ID(memberResource)}
			for _, version := range []struct {
				raw    string
				target *uint64
			}{
				{memberProvider, &entry.Source.ProviderVersion}, {memberMapping, &entry.Source.MappingVersion},
				{memberConnection, &entry.Source.ConnectionVersion},
			} {
				*version.target, err = positive(version.raw)
				if err != nil {
					return zero, err
				}
			}
			if !entry.Source.valid() {
				return zero, organization.ErrUnavailable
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
		last := result.Entries[len(result.Entries)-1].Parent.Scope
		result.Next = DirectoryTeamMemberInventoryCursor{source: s, group: last.GroupID, team: last.TeamID, user: last.UserID}
	}
	return result, nil
}

// Reuse the whole-inventory authority and directory_team_grants primary-key
// order. identity.directory_id uses C collation; text cursor parameters permit
// the empty starting key without an invalid empty domain value. Bound parents
// before exact child probes, including only delivered rows in those lookups.
// Roles remain raw historical facts; member evidence requires both parent epochs.
const directoryTeamMemberInventoryPageSQL = `WITH source AS MATERIALIZED (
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
 coalesce(d.provider_version::text,''),coalesce(d.mapping_version::text,''),coalesce(d.connection_version::text,''),
 m.user_id IS NOT NULL,coalesce(m.member_resource_id::text,''),coalesce(m.provider_version::text,''),
 coalesce(m.mapping_version::text,''),coalesce(m.connection_version::text,'')
FROM (SELECT 1) observation
LEFT JOIN page p ON true
LEFT JOIN LATERAL (
 SELECT * FROM organization.directory_team_role_grants d
 WHERE p.user_id IS NOT NULL AND d.tenant_id=p.tenant_id AND d.organization_id=p.organization_id AND d.user_id=p.user_id AND d.provider_id=p.provider_id
 AND d.connection_id=p.connection_id AND d.group_id=p.group_id AND d.team_id=p.team_id
 LIMIT 1
) d ON true
LEFT JOIN LATERAL (
 SELECT * FROM organization.directory_team_member_sources m
 WHERE p.user_id IS NOT NULL AND m.tenant_id=p.tenant_id AND m.organization_id=p.organization_id AND m.provider_id=p.provider_id
 AND m.connection_id=p.connection_id AND m.group_id=p.group_id AND m.team_id=p.team_id AND m.user_id=p.user_id
 AND m.grant_version=p.version AND m.organization_member_version=p.organization_member_version
 LIMIT 1
) m ON true
ORDER BY p.group_id,p.team_id,p.user_id`
