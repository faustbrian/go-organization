package postgres

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// PrivacyDirectoryMembershipExportConfig bounds the complete selected native
// directory partition. MaximumOrganizations is 1..4096 and
// MaximumSourceKeysPerOrganization is 1..128. MaximumBytes is
// 2..(1 MiB-4096), the existing Stage chunk ceiling. An inconclusive prefix or
// excess output is unavailable, never an empty or truncated projection.
type PrivacyDirectoryMembershipExportConfig struct {
	MaximumOrganizations             uint32
	MaximumSourceKeysPerOrganization uint32
	MaximumBytes                     uint64
}

// PrivacyDirectoryMembershipExportContributor is the opt-in scim/organization
// staged source-membership reader. It exports retained native source-scope IDs
// and exact optional native role selections, not effective permissions, local
// memberships, SCIM resource attributes, role labels or invented timestamps.
// Direct directory_membership_grants are excluded: their canonical static
// membership belongs to the separate organization contributor.
//
// Select only a qualified always-tracked native cohort. Every source creator,
// role-selection writer and withdrawal must retain the target-user lock and
// enable CoordinatorConfig.TrackLifecyclePositions from its first write.
// Installing tracking or observing a positive user position does not qualify
// imported or previously untracked history. The native SSO Group executor uses
// a concrete SCIM GroupsService; an SSO provider label alone proves no such
// ownership. This reader cannot enroll or repair an unsupported cohort.
//
// Install the native grant and optional-role schemas and all-state membership
// subject index before selection. No schema, writer, route, worker or complete
// export is activated here. The immutable contributor borrows only the original
// privacy Work and supports concurrent calls with separate serial-use Work.
type PrivacyDirectoryMembershipExportContributor struct {
	config PrivacyDirectoryMembershipExportConfig
}

var _ kernel.PrivacyExportStagedContributor = (*PrivacyDirectoryMembershipExportContributor)(nil)

// NewPrivacyDirectoryMembershipExportContributor selects a bounded native
// source reader. Invalid limits return ErrInvalidInput; no IO is performed.
func NewPrivacyDirectoryMembershipExportContributor(config PrivacyDirectoryMembershipExportConfig) (*PrivacyDirectoryMembershipExportContributor, error) {
	if !validPrivacyDirectoryMembershipExportConfig(config) {
		return nil, organization.ErrInvalidInput
	}
	return &PrivacyDirectoryMembershipExportContributor{config: config}, nil
}

func validPrivacyDirectoryMembershipExportConfig(c PrivacyDirectoryMembershipExportConfig) bool {
	return c.MaximumOrganizations > 0 && c.MaximumOrganizations <= 4096 &&
		c.MaximumSourceKeysPerOrganization > 0 && c.MaximumSourceKeysPerOrganization <= 128 &&
		c.MaximumBytes >= 2 && c.MaximumBytes <= (1<<20)-4096
}

func (*PrivacyDirectoryMembershipExportContributor) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "scim/organization", ContractID: "scim/organization/privacy-cut-v1", Version: 1}
}

func (p *PrivacyDirectoryMembershipExportContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if p == nil || ctx == nil || !validPrivacyDirectoryMembershipExportConfig(p.config) {
		return 0, organization.ErrInvalidInput
	}
	tenant, subject, projection, err := w.Scope(p)
	if err != nil {
		return 0, err
	}
	if projection.ContributorID != p.Descriptor().Owner || projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		return 0, identity.UnavailableError{}
	}
	position, err := w.ReadTrackedLifecyclePosition(ctx, p)
	if err != nil {
		return 0, err
	}
	rows, err := w.Query(ctx, p, privacyDirectoryMembershipExportSQL, string(tenant), string(subject),
		int32(p.config.MaximumOrganizations+1), int32(p.config.MaximumSourceKeysPerOrganization+1)) // #nosec G115 -- configuration validation bounds MaximumOrganizations to 1..4096 and MaximumSourceKeysPerOrganization to 1..128.
	if err != nil {
		return 0, err
	}
	if _, err := readPrivacyDirectoryMemberships(rows, tenant, subject, p.config); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return position, nil
}

func (p *PrivacyDirectoryMembershipExportContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	zero := kernel.PrivacyExportFragmentCapture{}
	if p == nil || ctx == nil || !validPrivacyDirectoryMembershipExportConfig(p.config) {
		return zero, organization.ErrInvalidInput
	}
	tenant, subject, binding, err := w.Scope(p)
	if err != nil {
		return zero, err
	}
	if binding.ContributorID != p.Descriptor().Owner || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 ||
		binding.ContractMajor != 1 || binding.ContractMinor != 0 || binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
		return zero, identity.UnavailableError{}
	}
	position, err := w.ReadTrackedLifecyclePosition(ctx, p)
	if err != nil {
		return zero, err
	}
	rows, err := w.Query(ctx, p, privacyDirectoryMembershipExportSQL, string(tenant), string(subject),
		int32(p.config.MaximumOrganizations+1), int32(p.config.MaximumSourceKeysPerOrganization+1)) // #nosec G115 -- configuration validation bounds MaximumOrganizations to 1..4096 and MaximumSourceKeysPerOrganization to 1..128.
	if err != nil {
		return zero, err
	}
	content, err := readPrivacyDirectoryMemberships(rows, tenant, subject, p.config)
	if err != nil {
		return zero, err
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	result := kernel.PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}
	if len(content) != 0 {
		if err := w.Stage(ctx, p, content); err != nil {
			return zero, err
		}
		result.Classification = identity.PrivacyExportFragmentData
	}
	return result, nil
}

// The retained grant key is organization/source-first, not subject-first.
// Inspect at most the configured source prefix plus one per subject-owned
// organization, then reject an inconclusive prefix instead of scanning it.
// Materialization prevents the subject predicate moving ahead of that bound.
// Role selection is a separate exact subject/source PK probe. LIMIT preserves
// the parameterized point probe rather than allowing a tenant-wide hash join.
// The original privacy Work holds the user lock; qualified native source
// writers lock that same target before changing these rows.
const privacyDirectoryMembershipExportSQL = `WITH installed AS MATERIALIZED (
 SELECT ` + privacySubjectAccessPathSQL + ` AS indexed
), members AS MATERIALIZED (
 SELECT organization_id,version FROM organization.memberships CROSS JOIN installed
 WHERE installed.indexed AND tenant_id=$1 AND user_id=$2
 ORDER BY organization_id LIMIT $3::integer
)
SELECT m.organization_id,m.version::text,g.inspected,g.provider_id,g.connection_id,g.group_id,g.team_id,
 g.version::text,g.organization_member_version::text,g.active::text,r.role_id,r.grant_version::text,
 installed.indexed
FROM installed LEFT JOIN members m ON true
LEFT JOIN LATERAL (
 WITH bounded AS MATERIALIZED (
  SELECT provider_id,connection_id,group_id,team_id,user_id,version,organization_member_version,active
  FROM organization.directory_team_grants
  WHERE tenant_id=$1 AND organization_id=m.organization_id
  ORDER BY provider_id,connection_id,group_id,team_id,user_id LIMIT $4::integer
 )
 SELECT (SELECT count(*)::integer FROM bounded) AS inspected,selected.*
 FROM (SELECT 1) anchor LEFT JOIN bounded selected ON selected.user_id=$2
) g ON true
LEFT JOIN LATERAL (
 SELECT role_id,grant_version FROM organization.directory_team_role_grants
 WHERE tenant_id=$1 AND organization_id=m.organization_id AND user_id=$2
 AND provider_id=g.provider_id AND connection_id=g.connection_id AND group_id=g.group_id AND team_id=g.team_id LIMIT 1
) r ON true
ORDER BY m.organization_id,g.provider_id,g.connection_id,g.group_id,g.team_id`

type privacyDirectoryMembershipExportRecord struct {
	scope                                             DirectoryTeamGrantScope
	grantVersion, memberVersion, currentMemberVersion uint64
	active                                            bool
	roleID                                            *string
	roleGrantVersion                                  uint64
}

type privacyDirectoryPortableMembership struct {
	ID             string   `json:"id"`
	OrganizationID string   `json:"organization_id"`
	Roles          []string `json:"roles"`
}

func readPrivacyDirectoryMemberships(rows privacySubjectRows, tenant identity.TenantID, subject identity.UserID, config PrivacyDirectoryMembershipExportConfig) ([]byte, error) {
	defer rows.Close()
	var records []privacyDirectoryMembershipExportRecord
	var organizations uint32
	var previousOrganization string
	seenEmpty := false
	encodedBytes := uint64(2)
	for rows.Next() {
		var organizationID, currentMember *string
		var inspected int32
		var provider, connection, group, team, grant, member, role, roleGrant *string
		// WorkRows accepts nullable text, not nullable boolean destinations.
		// Keep SQL NULL distinct from a retained source whose active flag is false.
		var active *string
		var indexed bool
		if err := rows.Scan(&organizationID, &currentMember, &inspected, &provider, &connection, &group, &team, &grant, &member, &active, &role, &roleGrant, &indexed); err != nil {
			return nil, err
		}
		if !indexed || inspected < 0 || uint32(inspected) > config.MaximumSourceKeysPerOrganization {
			return nil, identity.UnavailableError{}
		}
		if organizationID == nil {
			if seenEmpty || organizations != 0 || currentMember != nil || inspected != 0 || provider != nil || connection != nil || group != nil || team != nil || grant != nil || member != nil || active != nil || role != nil || roleGrant != nil {
				return nil, identity.UnavailableError{}
			}
			seenEmpty = true
			continue
		}
		if seenEmpty || currentMember == nil || !scope(*organizationID) {
			return nil, identity.UnavailableError{}
		}
		if *organizationID != previousOrganization {
			if previousOrganization > *organizationID || organizations >= config.MaximumOrganizations {
				return nil, identity.UnavailableError{}
			}
			previousOrganization = *organizationID
			organizations++
		}
		current, err := positive(*currentMember)
		if err != nil {
			return nil, err
		}
		if provider == nil {
			if connection != nil || group != nil || team != nil || grant != nil || member != nil || active != nil || role != nil || roleGrant != nil {
				return nil, identity.UnavailableError{}
			}
			continue
		}
		if inspected == 0 || connection == nil || group == nil || team == nil || grant == nil || member == nil || active == nil || (role == nil) != (roleGrant == nil) {
			return nil, identity.UnavailableError{}
		}
		if *active != "true" && *active != "false" {
			return nil, identity.UnavailableError{}
		}
		record := privacyDirectoryMembershipExportRecord{scope: DirectoryTeamGrantScope{
			TenantID: tenant, UserID: subject, OrganizationID: organization.ID(*organizationID), ProviderID: organization.ID(*provider),
			ConnectionID: organization.ID(*connection), GroupID: organization.ID(*group), TeamID: organization.ID(*team),
		}, currentMemberVersion: current, active: *active == "true", roleID: role}
		record.grantVersion, err = positive(*grant)
		if err != nil {
			return nil, err
		}
		record.memberVersion, err = positive(*member)
		if err != nil {
			return nil, err
		}
		if roleGrant != nil {
			record.roleGrantVersion, err = positive(*roleGrant)
			if err != nil {
				return nil, err
			}
		}
		portable, err := privacyDirectoryPortableRecord(record)
		if err != nil {
			return nil, err
		}
		wire, err := json.Marshal(portable)
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		encodedBytes += uint64(len(wire))
		if len(records) != 0 {
			encodedBytes++
		}
		if encodedBytes > config.MaximumBytes {
			return nil, identity.UnavailableError{}
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if organizations == 0 && !seenEmpty {
		return nil, identity.UnavailableError{}
	}
	return encodePrivacyDirectoryMemberships(records, config.MaximumBytes)
}

func privacyDirectoryPortableRecord(record privacyDirectoryMembershipExportRecord) (privacyDirectoryPortableMembership, error) {
	zero := privacyDirectoryPortableMembership{}
	id, err := record.scope.RecordID()
	if err != nil || record.grantVersion == 0 || record.memberVersion == 0 || record.memberVersion != record.currentMemberVersion {
		return zero, identity.UnavailableError{}
	}
	roles := []string{}
	if record.roleID != nil {
		// Native role withdrawal deletes its selection in the original target
		// Work. Provider retirement instead retains it while advancing only
		// the parent grant. That stale selection must deny, never become an
		// invented historical role or an empty successful export.
		if !record.active || record.roleGrantVersion != record.grantVersion || !scope(*record.roleID) || !privacyDirectoryPortableRole(*record.roleID) {
			return zero, identity.UnavailableError{}
		}
		roles = append(roles, *record.roleID)
	} else if record.roleGrantVersion != 0 {
		return zero, identity.UnavailableError{}
	}
	return privacyDirectoryPortableMembership{ID: id, OrganizationID: string(record.scope.OrganizationID), Roles: roles}, nil
}

// Identity V1 roles are opaque printable ASCII atoms, not role names or
// permission labels. The public portable renderer enforces the same boundary.
func privacyDirectoryPortableRole(value string) bool {
	return len(value) > 0 && len(value) <= 256 && strings.IndexFunc(value, func(r rune) bool {
		return r < '!' || r > '~' || r == '"' || r == '\\'
	}) == -1
}

func encodePrivacyDirectoryMemberships(records []privacyDirectoryMembershipExportRecord, maximum uint64) ([]byte, error) {
	if len(records) == 0 {
		return nil, nil
	}
	portable := make([]privacyDirectoryPortableMembership, 0, len(records))
	bytes := uint64(2)
	for _, record := range records {
		row, err := privacyDirectoryPortableRecord(record)
		if err != nil {
			return nil, err
		}
		wire, err := json.Marshal(row)
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		bytes += uint64(len(wire))
		if len(portable) != 0 {
			bytes++
		}
		if bytes > maximum {
			return nil, identity.UnavailableError{}
		}
		portable = append(portable, row)
	}
	slices.SortFunc(portable, func(a, b privacyDirectoryPortableMembership) int { return strings.Compare(a.ID, b.ID) })
	for i := 1; i < len(portable); i++ {
		if portable[i-1].ID == portable[i].ID {
			return nil, identity.UnavailableError{}
		}
	}
	return json.Marshal(portable)
}
