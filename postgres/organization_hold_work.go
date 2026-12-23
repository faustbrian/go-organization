package postgres

import (
	"context"
	"strconv"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func (p *Contributor) requireOrganizationHoldActor(ctx context.Context, w kernel.Work, c nativeCommand) error {
	in := c.hold
	if in == nil || p.organizationHold == nil || in.Profile != p.organizationHold.owner.config.Profile || in.Profile.ActorID != c.spec.Binding.UserID || in.Profile.TenantID != c.spec.Binding.TenantID {
		return identity.ForbiddenError{}
	}
	actor, err := readMember(ctx, w, c.spec.Binding.TenantID, c.org.ID, c.spec.Binding.UserID)
	if err != nil {
		return err
	}
	if actor != in.Actor || actor.Role != organization.RoleOwner || !actor.Active {
		return identity.ForbiddenError{}
	}
	scope, err := OrganizationAuthorityScope(c.spec.Binding.TenantID, c.org.ID, actor.UserID)
	if err != nil {
		return err
	}
	if err = authority.RequireAuthority(ctx, w, scope, actor.AuthorizationVersion, p.config.Session.MaximumDuration); err != nil {
		return authorityError(err)
	}
	return nil
}

// lockOrganizationHold reads the organization's current hold record under the
// organization row lock inside the caller's Work, so no hold change can commit
// until that Work ends. It returns the lifecycle, name and slug observed under
// the same lock. A legacy row reads Unknown; callers must treat Unknown as
// held. Missing rows and malformed hold state fail closed.
func lockOrganizationHold(ctx context.Context, w kernel.Work, tenant identity.TenantID, org organization.ID) (organization.OrganizationHoldRecord, organizationHoldRow, error) {
	var row organizationHoldRow
	var state, version, holdState, holdVersion string
	rows, err := w.Query(ctx, organizationHoldLockSQL, string(tenant), string(org))
	if err = one(rows, err, &row.name, &row.slug, &state, &version, &holdState, &holdVersion); err != nil {
		return organization.OrganizationHoldRecord{}, organizationHoldRow{}, err
	}
	row.lifecycle = organization.LifecycleState(state)
	n, err := positive(version)
	if err != nil {
		return organization.OrganizationHoldRecord{}, organizationHoldRow{}, err
	}
	record, err := organizationHoldRecord(tenant, org, n, holdState, holdVersion)
	return record, row, err
}

type organizationHoldRow struct {
	name, slug string
	lifecycle  organization.LifecycleState
}

func readOrganizationHoldWork(ctx context.Context, w kernel.Work, c nativeCommand) (organization.OrganizationHoldRecord, error) {
	record, row, err := lockOrganizationHold(ctx, w, c.spec.Binding.TenantID, c.org.ID)
	if err != nil {
		return organization.OrganizationHoldRecord{}, err
	}
	if row.name != c.org.Name || row.slug != c.org.Slug || row.lifecycle != c.hold.Lifecycle {
		return organization.OrganizationHoldRecord{}, identity.ConflictError{}
	}
	return record, nil
}

func (p *Contributor) mutateOrganizationHold(ctx context.Context, w kernel.Work, c nativeCommand) error {
	current, err := readOrganizationHoldWork(ctx, w, c)
	if err != nil {
		return err
	}
	if current != c.hold.Before {
		return identity.ConflictError{}
	}
	if err = p.requireOrganizationHoldActor(ctx, w, c); err != nil {
		return err
	}
	in := c.hold
	n, err := w.Exec(ctx, organizationHoldCASSQL, string(in.Before.TenantID), string(in.Before.OrganizationID), strconv.FormatUint(in.Before.OrganizationVersion, 10), strconv.FormatUint(in.Before.Version, 10), in.Before.State == organization.OrganizationHoldHeld, in.After.State == organization.OrganizationHoldHeld, strconv.FormatUint(in.After.Version, 10), strconv.FormatUint(in.After.OrganizationVersion, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (p *Contributor) checkOrganizationHold(ctx context.Context, w kernel.Work, c nativeCommand) error {
	current, err := readOrganizationHoldWork(ctx, w, c)
	if err != nil {
		return err
	}
	if current != c.hold.After {
		return identity.ConflictError{}
	}
	return p.requireOrganizationHoldActor(ctx, w, c)
}

// Reuse the original organization row and tenant serialization. No nullable
// boolean becomes inferred unheld; zero is solely explicit initialization.
const organizationHoldLockSQL = `SELECT name,slug,state,version::text,
 CASE WHEN deletion_legal_hold IS NULL AND deletion_legal_hold_version IS NULL THEN 'unknown'
  WHEN deletion_legal_hold IS TRUE AND deletion_legal_hold_version IS NOT NULL THEN 'held'
  WHEN deletion_legal_hold IS FALSE AND deletion_legal_hold_version IS NOT NULL THEN 'unheld' ELSE 'invalid' END,
 coalesce(deletion_legal_hold_version::text,'0')
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 FOR UPDATE`

const organizationHoldCASSQL = `UPDATE organization.organizations
SET deletion_legal_hold=$6,deletion_legal_hold_version=$7::numeric,version=$8::numeric
WHERE tenant_id=$1 AND organization_id=$2 AND version=$3::numeric
 AND (($4::numeric=0 AND deletion_legal_hold IS NULL AND deletion_legal_hold_version IS NULL)
  OR ($4::numeric>0 AND deletion_legal_hold_version=$4::numeric AND deletion_legal_hold IS NOT DISTINCT FROM $5))`
