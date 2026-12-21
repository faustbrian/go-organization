package postgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ObserveSCIMManagedReconcileDirectoryTeamMembership reads one exact mapped
// Group/team/User contribution inside the original SCIM dry-run Apply Work or
// separately selected Group-add preparation Apply/final-check invocation.
// It retains ObserveDirectoryTeamMembership's independent Local and Source
// semantics and current target versions. A missing/foreign target denies with
// no observation; a missing source returns Version zero. This does not read or
// change roles, validate external provider authority, or authorize a repair.
//
// The SCIM owner must derive the complete source from its explicit immutable
// mapping and locked genuine Group/User projections, retaining the original
// connection and credential fences. This method authenticates the exact
// original command/profile/scope, locks the active organization before the read
// and borrows only its Work, never the repository pool. Propagate every failure
// and retain ordinary final checks; Work/rows may not escape the callback.
func (r *Repository) ObserveSCIMManagedReconcileDirectoryTeamMembership(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, source DirectoryTeamGrantScope) (DirectoryTeamMembershipObservation, error) {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !source.validate() {
		return DirectoryTeamMembershipObservation{}, organization.ErrInvalidInput
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	if registration == kernel.SCIMManagedReconcileGroupAddRegistration() && err == nil {
		err = w.RequireFeatureExecutionCommand(ctx, owner, command)
	} else {
		err = w.RequireFeatureCommand(ctx, owner, command)
	}
	if err != nil {
		return DirectoryTeamMembershipObservation{}, err
	}
	spec, feature := command.Feature()
	_, final := owner.(kernel.FeatureCommitContributor)
	if err != nil || !feature || !final {
		return DirectoryTeamMembershipObservation{}, identity.ForbiddenError{}
	}
	if err := requireSCIMGroupMembershipObservationScope(binding, registration, lifecycle, spec, source); err != nil {
		return DirectoryTeamMembershipObservation{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var ownerVersion, credentialVersion string
	rows, err := w.Query(ctx, lockSCIMMembershipObservationOwnerSQL, string(source.TenantID), string(source.OrganizationID))
	if err := one(rows, err, &ownerVersion, &credentialVersion); err != nil {
		return DirectoryTeamMembershipObservation{}, err
	}
	var result DirectoryTeamMembershipObservation
	var sourceVersion, org, credential, member, authorizationVersion, team, user string
	rows, err = w.Query(ctx, directoryTeamMembershipSQL, string(source.TenantID), string(source.OrganizationID), string(source.ProviderID), string(source.ConnectionID), string(source.GroupID), string(source.TeamID), string(source.UserID))
	if err := one(rows, err, &result.Local, &result.Source, &sourceVersion, &org, &credential, &member, &authorizationVersion, &team, &user); err != nil {
		return DirectoryTeamMembershipObservation{}, err
	}
	if org != ownerVersion || credential != credentialVersion {
		return DirectoryTeamMembershipObservation{}, identity.ForbiddenError{}
	}
	result.Version, err = strconv.ParseUint(sourceVersion, 10, 64)
	if err != nil || strconv.FormatUint(result.Version, 10) != sourceVersion {
		return DirectoryTeamMembershipObservation{}, organization.ErrUnavailable
	}
	for _, item := range []struct {
		raw    string
		target *uint64
	}{
		{org, &result.OrganizationVersion}, {credential, &result.CredentialVersion},
		{member, &result.MemberVersion}, {authorizationVersion, &result.MemberAuthorizationVersion},
		{team, &result.TeamVersion}, {user, &result.UserVersion},
	} {
		*item.target, err = positive(item.raw)
		if err != nil {
			return DirectoryTeamMembershipObservation{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return DirectoryTeamMembershipObservation{}, err
	}
	return result, nil
}

func requireSCIMGroupMembershipObservationScope(binding identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, spec identity.FeatureCommandSpec, source DirectoryTeamGrantScope) error {
	if registration == kernel.SCIMManagedReconcileGroupAddRegistration() {
		return requireSCIMGroupAddObservationScope(binding, registration, lifecycle, spec, source)
	}
	if !source.validate() {
		return identity.ForbiddenError{}
	}
	return requireSCIMMembershipObservationScope(binding, registration, lifecycle, spec, DirectoryMembershipSource{
		TenantID: source.TenantID, OrganizationID: source.OrganizationID, ProviderID: source.ProviderID,
		ConnectionID: source.ConnectionID, ResourceID: source.GroupID, UserID: source.UserID,
	})
}
