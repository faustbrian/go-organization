package postgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// ReadOrganizationHold is the original primary owner's bounded trusted read
// projection. It is not authentication: the selected root owner supplies that
// and its separate legal-hold policy. Missing schema/subject returns no record.
func (r *Repository) ReadOrganizationHold(ctx context.Context, q organization.OrganizationHoldQuery) (organization.OrganizationHoldObservation, error) {
	if ctx == nil || r == nil || r.pool == nil || !scope(string(q.TenantID)) || !scope(string(q.OrganizationID)) || !scope(string(q.ActorID)) {
		return organization.OrganizationHoldObservation{}, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var out organization.OrganizationHoldObservation
	var version, owners, actorVersion, authorityVersion, holdVersion, holdState string
	err := r.pool.Raw().QueryRow(bounded, organizationHoldReadSQL, string(q.TenantID), string(q.OrganizationID), string(q.ActorID)).Scan(&out.Organization.Slug, &out.Organization.Name, &version, &owners, &out.Lifecycle, &out.Actor.Role, &actorVersion, &authorityVersion, &holdState, &holdVersion)
	if err != nil {
		return organization.OrganizationHoldObservation{}, storageError(bounded, err)
	}
	out.Organization.ID, out.Organization.TenantID = q.OrganizationID, q.TenantID
	out.Organization.Active = out.Lifecycle == organization.LifecycleActive
	out.Actor.TenantID, out.Actor.OrganizationID, out.Actor.UserID, out.Actor.Active = q.TenantID, q.OrganizationID, q.ActorID, true
	if out.Organization.Version, err = positive(version); err != nil {
		return organization.OrganizationHoldObservation{}, err
	}
	if out.OwnerCount, err = positive(owners); err != nil {
		return organization.OrganizationHoldObservation{}, err
	}
	if out.Actor.Version, err = positive(actorVersion); err != nil {
		return organization.OrganizationHoldObservation{}, err
	}
	if out.Actor.AuthorizationVersion, err = positive(authorityVersion); err != nil {
		return organization.OrganizationHoldObservation{}, err
	}
	record, err := organizationHoldRecord(q.TenantID, q.OrganizationID, out.Organization.Version, holdState, holdVersion)
	if err != nil {
		return organization.OrganizationHoldObservation{}, err
	}
	out.Record = record
	return out, bounded.Err()
}

func organizationHoldRecord(tenant identity.TenantID, org organization.ID, version uint64, holdState, holdVersion string) (organization.OrganizationHoldRecord, error) {
	record := organization.OrganizationHoldRecord{TenantID: tenant, OrganizationID: org, OrganizationVersion: version}
	var err error
	if record.Version, err = strconv.ParseUint(holdVersion, 10, 64); err != nil || strconv.FormatUint(record.Version, 10) != holdVersion {
		return organization.OrganizationHoldRecord{}, organization.ErrUnavailable
	}
	switch holdState {
	case "unknown":
		record.State = organization.OrganizationHoldUnknown
	case "held":
		record.State = organization.OrganizationHoldHeld
	case "unheld":
		record.State = organization.OrganizationHoldUnheld
	default:
		return organization.OrganizationHoldRecord{}, organization.ErrUnavailable
	}
	if record.Validate() != nil {
		return organization.OrganizationHoldRecord{}, organization.ErrUnavailable
	}
	return record, nil
}

const organizationHoldReadSQL = `SELECT o.slug,o.name,o.version::text,o.owner_count::text,o.state,a.role,a.version::text,a.authorization_version::text,
 CASE WHEN o.deletion_legal_hold IS NULL AND o.deletion_legal_hold_version IS NULL THEN 'unknown'
  WHEN o.deletion_legal_hold IS TRUE AND o.deletion_legal_hold_version IS NOT NULL THEN 'held'
  WHEN o.deletion_legal_hold IS FALSE AND o.deletion_legal_hold_version IS NOT NULL THEN 'unheld' ELSE 'invalid' END,
 coalesce(o.deletion_legal_hold_version::text,'0')
FROM organization.organizations o JOIN organization.memberships a USING(tenant_id,organization_id)
WHERE o.tenant_id=$1 AND o.organization_id=$2 AND a.user_id=$3 AND o.state IN('active','archived') AND a.state='active' AND a.role='owner'`
