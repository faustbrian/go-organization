package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ActiveUserMembershipReader borrows the original primary transaction's bounded
// query capability. kernel.Work implements it without exposing its connection.
// The caller retains Work, transaction, deadline and authorization ownership.
type ActiveUserMembershipReader interface {
	Query(context.Context, string, ...any) (*kernel.WorkRows, error)
}

// Password SSO enforcement needs every active organization, not a permissive
// truncated subset. Read one extra row to reject a set exceeding its 64-owner
// bound without returning any prefix or inventing an organization selection.
const activeUserMembershipLimit = 64

const readActiveUserMembershipsSQL = `SELECT m.tenant_id,m.user_id,m.organization_id,m.role,m.version::text,m.authorization_version::text
FROM organization.memberships m JOIN organization.organizations o USING(tenant_id,organization_id)
WHERE m.tenant_id=$1 AND m.user_id=$2 AND m.state='active' AND o.state='active'
ORDER BY m.organization_id COLLATE "C" LIMIT 65`

// ReadActiveUserMemberships reads the exact tenant/user's complete current active
// memberships in bytewise organization-ID order, excluding inactive organizations.
// An explicit non-nil empty slice is valid. More than 64 matches returns ErrLimit
// and no prefix. Invalid stored facts and borrowed reader failures, including a
// shorter Work lifetime, become ErrUnavailable. Cancellation or deadline
// expiry of ctx remains recognizable.
//
// This is a trusted storage seam, not authentication or permission admission.
// After actual password authentication the caller must pass that selected user
// and the same primary Work that commits the password result. It must already
// hold identity's exact tenant coordinator serialization through commit. Native
// organization writers share that domain lock before their aggregate locks (see
// identity/postgres.configureKernelWork); no new row-lock order is introduced.
// Out-of-band writers must honor the same serialization contract. The caller
// evaluates current SSO policy and owns denial; these structural members grant no
// authority, and this function owns no transaction, cache or policy projection.
func ReadActiveUserMemberships(ctx context.Context, q ActiveUserMembershipReader, tenant identity.TenantID, user identity.UserID) ([]organization.Member, error) {
	if ctx == nil || q == nil || !scope(string(tenant)) || !scope(string(user)) {
		return nil, organization.ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := q.Query(ctx, readActiveUserMembershipsSQL, string(tenant), string(user))
	if err != nil {
		return nil, storageError(ctx, err)
	}
	if rows == nil {
		return nil, organization.ErrUnavailable
	}
	defer rows.Close()
	members := make([]organization.Member, 0)
	for rows.Next() {
		if len(members) == activeUserMembershipLimit {
			return nil, organization.ErrLimit
		}
		var rowTenant, rowUser, organizationID, role, version, authorityVersion string
		if err := rows.Scan(&rowTenant, &rowUser, &organizationID, &role, &version, &authorityVersion); err != nil {
			return nil, storageError(ctx, err)
		}
		if rowTenant != string(tenant) || rowUser != string(user) || !scope(organizationID) || !organization.Role(role).Valid() {
			return nil, organization.ErrUnavailable
		}
		if len(members) > 0 && organizationID <= string(members[len(members)-1].OrganizationID) {
			return nil, organization.ErrUnavailable
		}
		member := organization.Member{TenantID: tenant, UserID: user, OrganizationID: organization.ID(organizationID), Role: organization.Role(role), Active: true}
		if member.Version, err = positive(version); err != nil {
			return nil, err
		}
		if member.AuthorizationVersion, err = positive(authorityVersion); err != nil {
			return nil, err
		}
		members = append(members, member)
	}
	if err := rows.Err(); err != nil {
		return nil, storageError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return members, nil
}
