package credentialauthority

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-organization/postgres/internal/observationclock"
)

var _ organization.CredentialAuthorityReader = (*Repository)(nil)

// maximumStampLead bounds how far the application clock may run ahead of
// database time when it stamps an observation. The database fence judges
// only the stamps, so without this bound a clock that leads and then stops or
// slows would keep an observation valid for as long as it leads. The fence
// admits stamps within the same bound.
const maximumStampLead = observationclock.MaximumStampLead

// ObserveCredentialAuthority reads active organization ownership independently
// of any creator. ActorID selects an actual current member and its scoped policy
// epoch only when explicitly requested. These uncached storage facts grant no
// authentication or permission. All failures return a zero projection.
func (r *Repository) ObserveCredentialAuthority(ctx context.Context, q organization.CredentialAuthorityQuery) (organization.CredentialAuthorityObservation, error) {
	if r == nil || r.pool == nil || r.clock == nil || ctx == nil || q.Validate() != nil {
		return organization.CredentialAuthorityObservation{}, organization.ErrInvalidInput
	}
	start := r.clock.Now().UTC()
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	o := organization.CredentialAuthorityObservation{TenantID: q.TenantID, OrganizationID: q.OrganizationID, ReadStartedAt: start, ValidUntil: start.Add(20 * time.Second)}
	var version, credential, member, authorizationVersion, role string
	var database time.Time
	var err error
	if q.ActorID == "" {
		err = r.pool.Raw().QueryRow(ctx, `SELECT version::text,credential_version::text,clock_timestamp()
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='active'`, string(q.TenantID), string(q.OrganizationID)).Scan(&version, &credential, &database)
	} else {
		err = r.pool.Raw().QueryRow(ctx, `SELECT o.version::text,o.credential_version::text,m.version::text,m.authorization_version::text,m.role,clock_timestamp()
FROM organization.organizations o JOIN organization.memberships m USING(tenant_id,organization_id)
WHERE o.tenant_id=$1 AND o.organization_id=$2 AND m.user_id=$3 AND o.state='active' AND m.state='active'`, string(q.TenantID), string(q.OrganizationID), string(q.ActorID)).Scan(&version, &credential, &member, &authorizationVersion, &role, &database)
	}
	if err != nil {
		return organization.CredentialAuthorityObservation{}, storageError(ctx, err)
	}
	read := time.Now()
	if start.Sub(database) > maximumStampLead {
		return organization.CredentialAuthorityObservation{}, organization.ErrForbidden
	}
	if o.Version, err = positive(version); err != nil {
		return organization.CredentialAuthorityObservation{}, err
	}
	if o.CredentialVersion, err = positive(credential); err != nil {
		return organization.CredentialAuthorityObservation{}, err
	}
	if q.ActorID != "" {
		o.Actor = organization.Member{TenantID: q.TenantID, OrganizationID: q.OrganizationID, UserID: q.ActorID, Role: organization.Role(role), Active: true}
		if o.Actor.Version, err = positive(member); err != nil {
			return organization.CredentialAuthorityObservation{}, err
		}
		if o.Actor.AuthorizationVersion, err = positive(authorizationVersion); err != nil {
			return organization.CredentialAuthorityObservation{}, err
		}
		scope, err := OrganizationAuthorityScope(q.TenantID, q.OrganizationID, q.ActorID)
		if err != nil {
			return organization.CredentialAuthorityObservation{}, err
		}
		store, err := authority.NewAuthorityStore(r.pool.Raw(), r.maximum)
		if err != nil {
			return organization.CredentialAuthorityObservation{}, organization.ErrUnavailable
		}
		current, err := store.Get(ctx, scope)
		if err != nil {
			return organization.CredentialAuthorityObservation{}, publicTeamAuthorityError(err)
		}
		if current.Version != o.Actor.AuthorizationVersion {
			return organization.CredentialAuthorityObservation{}, organization.ErrForbidden
		}
	}
	if err := ctx.Err(); err != nil {
		return organization.CredentialAuthorityObservation{}, err
	}
	o.VerifiedAt = r.clock.Now().UTC()
	// VerifiedAt may trail the database read by the real time spent since.
	if o.VerifiedAt.Sub(database) > maximumStampLead+time.Since(read) {
		return organization.CredentialAuthorityObservation{}, organization.ErrForbidden
	}
	if err := o.Validate(q, o.VerifiedAt); err != nil {
		return organization.CredentialAuthorityObservation{}, err
	}
	return o, nil
}

// RequireCredentialAuthority fences the exact observed active organization and
// optional actual member in the invoking contributor's existing Work. It owns
// no transaction and invokes no policy callback. Call after identity/session
// row locks; retained SHARE locks follow owner, member, scoped authorization.
// The primary clock check follows all waits and never renews original freshness.
// The consumer separately binds these facts to its command, authenticates its
// credential and enforces current permission policy. This fence grants neither.
func (r *Repository) RequireCredentialAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, o organization.CredentialAuthorityObservation) error {
	return r.requireCredentialAuthority(ctx, w, owner, nil, o)
}

// RequireProviderDeletionAuthority fences the original organization and actual
// human member only in the exact provider-delete v1 owner's Apply or final
// commit check. The immutable command must bind the observed organization.
// Call after identity/session locks, before provider locks, and propagate every
// error. Repeated checks retain the original observation and freshness.
//
// The organization row uses NO KEY UPDATE, followed by the same membership and
// scoped-policy SHARE checks as RequireCredentialAuthority. This avoids a SHARE
// lock upgrade when the deletion projection's deferred trigger advances the
// organization after final checks. The fence itself performs no writes, owns
// no transaction and invokes no policy callback; it grants no authentication or
// permission. The SSO owner must enforce its complete command and current policy.
func (r *Repository) RequireProviderDeletionAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, o organization.CredentialAuthorityObservation) error {
	return r.requireCredentialAuthority(ctx, w, owner, &command, o)
}

func (r *Repository) requireCredentialAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, providerDeletion *identity.Command, o organization.CredentialAuthorityObservation) error {
	if r == nil || r.pool == nil || r.clock == nil || ctx == nil || owner == nil {
		return organization.ErrInvalidInput
	}
	q := organization.CredentialAuthorityQuery{TenantID: o.TenantID, OrganizationID: o.OrganizationID, ActorID: o.Actor.UserID}
	if o.Validate(q, r.clock.Now().UTC()) != nil {
		return identity.ForbiddenError{}
	}
	b, feature, lifecycle, err := w.FeatureScope(owner)
	if err != nil {
		return identity.ForbiddenError{}
	}
	if providerDeletion != nil {
		if err := w.RequireFeatureExecutionCommand(ctx, owner, *providerDeletion); err != nil {
			return err
		}
	}
	query, err := credentialAuthorityOrganizationQuery(b, feature, lifecycle, providerDeletion, o)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var version, credential string
	rows, err := w.Query(ctx, query, string(o.TenantID), string(o.OrganizationID))
	if err := one(rows, err, &version, &credential); err != nil {
		return err
	}
	if version != strconv.FormatUint(o.Version, 10) || credential != strconv.FormatUint(o.CredentialVersion, 10) {
		return identity.ForbiddenError{}
	}
	if q.ActorID != "" {
		var member, authorizationVersion, role string
		rows, err := w.Query(ctx, `SELECT version::text,authorization_version::text,role
FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' FOR SHARE`, string(o.TenantID), string(o.OrganizationID), string(q.ActorID))
		if err := one(rows, err, &member, &authorizationVersion, &role); err != nil {
			return err
		}
		if member != strconv.FormatUint(o.Actor.Version, 10) || authorizationVersion != strconv.FormatUint(o.Actor.AuthorizationVersion, 10) || role != string(o.Actor.Role) {
			return identity.ForbiddenError{}
		}
		scope, err := OrganizationAuthorityScope(o.TenantID, o.OrganizationID, q.ActorID)
		if err != nil {
			return err
		}
		if err := authority.RequireAuthority(ctx, w, scope, o.Actor.AuthorizationVersion, r.maximum); err != nil {
			return authorityError(err)
		}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return observationclock.ValidateAtDatabaseTime(o, q, now)
}

func credentialAuthorityOrganizationQuery(b identity.CommandBinding, feature kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, providerDeletion *identity.Command, o organization.CredentialAuthorityObservation) (string, error) {
	actor := o.Actor.UserID
	if b.TenantID != o.TenantID || actor != "" && (b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(actor)) {
		return "", identity.ForbiddenError{}
	}
	if providerDeletion == nil {
		return `SELECT version::text,credential_version::text
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='active' FOR SHARE`, nil
	}

	// Match the kernel's closed provider-deletion lifecycle profile, not merely
	// its operation name: only this successor can defer organization projection
	// until after all checks (go-identity/postgres/provider_deletion_lifecycle.go).
	op := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider.delete", SchemaID: "sso-provider-delete-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.providers", Version: 1}
	if feature.Operation != op || feature.Contributor != descriptor || b.ValidateFor(op) != nil ||
		actor == "" || b.UserID != actor || lifecycle.EventType != "enterprise_provider.deletion_requested.v1" ||
		lifecycle.BeforeVersion == 0 || op.ValidateRecordVersions(lifecycle.BeforeVersion, lifecycle.AfterVersion) != nil {
		return "", identity.ForbiddenError{}
	}
	spec, ok := providerDeletion.Feature()
	if !ok || spec.Binding != b || spec.Operation != op {
		return "", identity.ForbiddenError{}
	}
	organizations := 0
	for _, field := range spec.Fields {
		if field.Name != "organization" {
			continue
		}
		if field.Value.Kind != identity.FeatureText || field.Value.Text != string(o.OrganizationID) {
			return "", identity.ForbiddenError{}
		}
		organizations++
	}
	if organizations != 1 {
		return "", identity.ForbiddenError{}
	}
	return `SELECT version::text,credential_version::text
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='active' FOR NO KEY UPDATE`, nil
}
