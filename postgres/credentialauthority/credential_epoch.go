package credentialauthority

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// CredentialEpoch is an organization's current credential epoch in any
// lifecycle state. Archive and deletion advance the epoch and restore never
// rewinds it, so a credential issued at an older epoch is unusable for good.
// It grants no authority: it lets a credential owner retire such credentials
// after the organization stopped being active, which the active-only
// CredentialAuthorityObservation cannot see.
type CredentialEpoch struct {
	TenantID          identity.TenantID
	OrganizationID    organization.ID
	State             organization.LifecycleState
	Version           uint64
	CredentialVersion uint64
}

// Retired reports whether the organization is archived or deleted.
func (e CredentialEpoch) Retired() bool {
	return e.State == organization.LifecycleArchived || e.State == lifecycleDeleted
}

const lifecycleDeleted organization.LifecycleState = "deleted"

func (e CredentialEpoch) valid() bool {
	return scope(string(e.TenantID)) && scope(string(e.OrganizationID)) && e.Version > 0 && e.CredentialVersion > 0 &&
		(e.State == organization.LifecycleActive || e.Retired())
}

// ObserveCredentialEpoch reads one organization's state and credential epoch
// from the primary. A missing or hard-deleted organization returns
// ErrForbidden; all failures return a zero value. It is uncached and never
// authenticates anyone: never use it to verify a credential, which needs the
// active-only ObserveCredentialAuthority. Authorize the caller before calling,
// and never disclose the state or whether a row was found to the caller.
func (r *Repository) ObserveCredentialEpoch(ctx context.Context, tenant identity.TenantID, org organization.ID) (CredentialEpoch, error) {
	if r == nil || r.pool == nil || ctx == nil || !scope(string(tenant)) || !scope(string(org)) {
		return CredentialEpoch{}, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var state, version, credential string
	err := r.pool.Raw().QueryRow(ctx, `SELECT state,version::text,credential_version::text
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(org)).Scan(&state, &version, &credential)
	if err != nil {
		return CredentialEpoch{}, storageError(ctx, err)
	}
	e := CredentialEpoch{TenantID: tenant, OrganizationID: org, State: organization.LifecycleState(state)}
	if e.Version, err = positive(version); err != nil {
		return CredentialEpoch{}, err
	}
	if e.CredentialVersion, err = positive(credential); err != nil {
		return CredentialEpoch{}, err
	}
	if !e.valid() {
		return CredentialEpoch{}, organization.ErrUnavailable
	}
	return e, nil
}

// RequireCredentialEpoch fences the exact observed state and epoch in the
// invoking contributor's existing Work, holding the organization row FOR SHARE
// so no lifecycle transition commits under it. Lock order: call it before
// locking any credential row of that organization. A missing row is
// Forbidden: a hard delete is no proof of retirement and grants no action. It owns no transaction and
// invokes no policy callback; the consumer authorizes its own command. A
// changed state, version or epoch returns ForbiddenError.
func (r *Repository) RequireCredentialEpoch(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, e CredentialEpoch) error {
	if r == nil || r.pool == nil || ctx == nil || owner == nil {
		return organization.ErrInvalidInput
	}
	if !e.valid() {
		return identity.ForbiddenError{}
	}
	b, _, _, err := w.FeatureScope(owner)
	if err != nil || b.TenantID != e.TenantID {
		return identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var state, version, credential string
	rows, err := w.Query(ctx, `SELECT state,version::text,credential_version::text
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 FOR SHARE`, string(e.TenantID), string(e.OrganizationID))
	if err := one(rows, err, &state, &version, &credential); err != nil {
		return err
	}
	if state != string(e.State) || version != strconv.FormatUint(e.Version, 10) || credential != strconv.FormatUint(e.CredentialVersion, 10) {
		return identity.ForbiddenError{}
	}
	return nil
}
