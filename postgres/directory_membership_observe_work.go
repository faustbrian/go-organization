package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

const lockSCIMMembershipObservationOwnerSQL = `SELECT version::text,credential_version::text
FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='active' FOR SHARE`

// ObserveSCIMManagedReconcileDirectoryMembershipAttribution reads exact current
// membership origins only inside the original managed SCIM reconciliation
// dry-run's Apply callback. It takes an active organization SHARE lock before
// reading through the borrowed Work; it never consults the repository pool,
// changes state, or creates a command. The source must match the original
// tenant, organization, provider and connection. Targets must come from the
// caller's exact locked connection projection, not untrusted selectors.
//
// This is an observation, not authentication or authorization. The SCIM owner
// must first retain its original credential-authority and connection fences,
// propagate every failure, and perform its ordinary final checks. Local and
// other-source flags retain ObserveDirectoryMembershipAttribution semantics;
// a rebound resource returns organization.ErrConflict. Every failure returns
// a zero projection. Work and rows must not escape the synchronous callback.
func (r *Repository) ObserveSCIMManagedReconcileDirectoryMembershipAttribution(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, source DirectoryMembershipSource) (DirectoryMembershipAttribution, error) {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !source.validate() {
		return DirectoryMembershipAttribution{}, organization.ErrInvalidInput
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return DirectoryMembershipAttribution{}, err
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	spec, feature := command.Feature()
	_, final := owner.(kernel.FeatureCommitContributor)
	if err != nil || !feature || !final {
		return DirectoryMembershipAttribution{}, identity.ForbiddenError{}
	}
	if err := requireSCIMMembershipObservationScope(binding, registration, lifecycle, spec, source); err != nil {
		return DirectoryMembershipAttribution{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()

	// Canonical membership/source writers take NO KEY UPDATE on this owner.
	// Lock separately so a wait cannot leave the joined read on its pre-lock
	// statement snapshot. Do not use the inserting tenant membership mutex.
	var ownerVersion, credentialVersion string
	rows, err := w.Query(ctx, lockSCIMMembershipObservationOwnerSQL, string(source.TenantID), string(source.OrganizationID))
	if err := one(rows, err, &ownerVersion, &credentialVersion); err != nil {
		return DirectoryMembershipAttribution{}, err
	}
	var row directoryMembershipAttributionRow
	rows, err = w.Query(ctx, observeDirectoryMembershipAttributionSQL, string(source.TenantID), string(source.OrganizationID), string(source.UserID), string(source.ProviderID), string(source.ConnectionID))
	if err := one(rows, err, &row.role, &row.memberVersion, &row.memberEpoch, &row.memberActive, &row.resource, &row.contributionVersion, &row.contributionActive, &row.ownerVersion, &row.credentialVersion, &row.otherSource); err != nil {
		return DirectoryMembershipAttribution{}, err
	}
	if err := ctx.Err(); err != nil {
		return DirectoryMembershipAttribution{}, err
	}
	if row.ownerVersion != ownerVersion || row.credentialVersion != credentialVersion {
		return DirectoryMembershipAttribution{}, identity.ForbiddenError{}
	}
	return row.attribution(source)
}

func requireSCIMMembershipObservationScope(binding identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, spec identity.FeatureCommandSpec, source DirectoryMembershipSource) error {
	expected := kernel.SCIMManagedReconcileDryRunRegistration()
	if registration != expected || lifecycle != (kernel.LifecyclePlan{}) || spec.Operation != expected.Operation || spec.Binding != binding ||
		binding.ValidateFor(expected.Operation) != nil || binding.TenantID != source.TenantID || binding.RecordID != string(source.ConnectionID) ||
		binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) {
		return identity.ForbiddenError{}
	}
	for _, selector := range []struct{ name, value string }{
		{"organization", string(source.OrganizationID)},
		{"provider", string(source.ProviderID)},
		{"connection", string(source.ConnectionID)},
	} {
		found := false
		for _, field := range spec.Fields {
			if field.Name != selector.name {
				continue
			}
			if found || field.Value.Kind != identity.FeatureText || field.Value.Text != selector.value {
				return identity.ForbiddenError{}
			}
			found = true
		}
		if !found {
			return identity.ForbiddenError{}
		}
	}
	return nil
}
