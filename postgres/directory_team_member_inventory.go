package postgres

import (
	"context"
	"fmt"

	organization "github.com/faustbrian/go-organization"
)

// DirectoryTeamMemberInventoryEntry separates unchanged parent/role facts from
// optional last authenticated member-write evidence at exactly Parent.Version
// and Parent.MemberVersion. Source is zero for legacy or invalidated evidence.
// Even a nonzero Source cannot prove a unique source member or authorize removal.
type DirectoryTeamMemberInventoryEntry struct {
	Parent DirectoryTeamInventoryEntry
	Source DirectoryTeamMemberSource
}

// DirectoryTeamMemberInventory has the same ordering, bound and completeness
// contract as DirectoryTeamInventory. Complete concerns retained parents only;
// missing member provenance never makes the parent inventory incomplete.
type DirectoryTeamMemberInventory struct {
	Entries  []DirectoryTeamMemberInventoryEntry
	Complete bool
}

func (DirectoryTeamMemberInventoryEntry) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamMemberInventoryEntry(redacted)"))
}

func (DirectoryTeamMemberInventory) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamMemberInventory(redacted)"))
}

func (DirectoryTeamMemberInventoryEntry) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func (DirectoryTeamMemberInventory) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// ObserveDirectoryTeamMemberInventory adds optional last-member-write evidence
// to ObserveDirectoryTeamInventory in the same bounded primary snapshot. Install
// DirectoryTeamMemberMigrationSource first. All original source admission,
// no-prefix, error and privacy rules apply. This trusted owner read admits no
// caller and proves neither source validity, effective access, unique origin nor
// absence-based removal. Old binaries advancing a parent invalidate old evidence
// through exact parent/member version equality, without accessing the new table.
func (r *Repository) ObserveDirectoryTeamMemberInventory(ctx context.Context, s DirectoryTeamInventoryScope, limit uint16) (DirectoryTeamMemberInventory, error) {
	return r.observeDirectoryTeamInventory(ctx, s, limit, true)
}

// The existing query bounds admitted parents before both full-key child lookups.
// Matching both retained epochs prevents legacy/role-only writers lending an old
// resource to a newer parent; current users, links and roles are never consulted.
const directoryTeamMemberInventorySQL = `WITH inventory(
 source,over_budget,has_parent,group_id,team_id,user_id,active,parent_version,member_version,
 has_role,role_resource,role_id,role_grant_version,binding_version,role_provider_version,role_mapping_version,role_connection_version
) AS MATERIALIZED (` + directoryTeamInventorySQL + `)
SELECT i.*,m.user_id IS NOT NULL,coalesce(m.member_resource_id::text,''),coalesce(m.provider_version::text,''),
 coalesce(m.mapping_version::text,''),coalesce(m.connection_version::text,'')
FROM inventory i
LEFT JOIN LATERAL (
 SELECT * FROM organization.directory_team_member_sources m
 WHERE i.has_parent AND m.tenant_id=$1 AND m.organization_id=$2 AND m.provider_id=$3 AND m.connection_id=$4
 AND m.group_id=i.group_id AND m.team_id=i.team_id AND m.user_id=i.user_id
 AND m.grant_version::text=i.parent_version AND m.organization_member_version::text=i.member_version
 LIMIT 1
) m ON true
ORDER BY i.group_id,i.team_id,i.user_id`
