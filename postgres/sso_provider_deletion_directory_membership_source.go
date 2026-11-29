package postgres

import (
	"context"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDeletionDirectoryMembershipSourceRetirementOperation identifies
// policy-authorized interim source withdrawal, not effective membership removal
// or an independent-survivor claim. Use the exact removal scope's immutable
// Fields and contribution RecordID, including its membership incarnation.
func SSOProviderDeletionDirectoryMembershipSourceRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.retire-scim-membership-source",
		SchemaID: "sso-provider-deletion-scim-membership-source-retirement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
}

// SSOProviderDeletionDirectoryMembershipSourceRetirementDescriptor identifies
// the original SSO owner of current human, deletion and retained SCIM policy
// admission. Its policy callback must accept this exact operation independently
// of the existing last-source removal operation.
func SSOProviderDeletionDirectoryMembershipSourceRetirementDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-scim-membership-source-retirement", Version: 1}
}

// SSOProviderDeletionDirectoryMembershipSourceRetirementTransition describes one
// exact contribution successor without advancing effective membership. Invalid
// scope returns zero. The last-source removal lifecycle remains distinct.
func SSOProviderDeletionDirectoryMembershipSourceRetirementTransition(s SSOProviderDeletionDirectoryMembershipRemovalScope) kernel.LifecyclePlan {
	if !s.valid() {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "organization.provider_directory_membership.source_retired.v1",
		BeforeVersion: s.ExpectedVersion, AfterVersion: s.ExpectedVersion + 1}
}

// SSOProviderDeletionDirectoryMembershipSourceRetirementResult retains opaque
// original-Work custody for the final check. Version describes only the selected
// contribution's provisional successor. This is not a receipt, cursor or signed
// consumer acknowledgement; the original native journal resolves unknown/replay.
type SSOProviderDeletionDirectoryMembershipSourceRetirementResult struct {
	Version uint64
	state   *providerDeletionMembershipRemovalState
}

// RetireSSOProviderDirectoryMembershipSource withdraws one exact active source
// contribution under retained SCIM removal policy, only while another active
// contribution remains in the same current ordinary member incarnation. That
// remaining source may belong to the same deleted provider: it preserves interim
// provenance, not independent provider authority. This operation must not consume
// the last source; use the distinct last-source removal command for that effect.
//
// Borrow the original SSO Work after native identity/session and directory-status
// fences, before organization SHARE or provider/connection locks. Canonical tenant
// and organization locks precede current operator/member/source/policy checks.
// Call Require in the original CheckFeatureCommit and abort on every error.
// Only selected source activity/version change; current membership, scoped and
// organization epochs, sessions, holds and retained history remain unchanged.
// The owner must retain its live provider/cascade/hold/policy fence. No transaction,
// replay journal, consumer receipt or acknowledgement is created here.
func (r *Repository) RetireSSOProviderDirectoryMembershipSource(ctx context.Context, w kernel.Work, owner SSOProviderDeletionDirectoryMembershipRemovalContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipRemovalScope, current organization.CredentialAuthorityObservation) (SSOProviderDeletionDirectoryMembershipSourceRetirementResult, error) {
	var zero SSOProviderDeletionDirectoryMembershipSourceRetirementResult
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() {
		return zero, organization.ErrInvalidInput
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	if err := requireSSOProviderMembershipSourceBinding(ctx, w, owner, command, s, current); err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	d := s.Source
	if err := lockMembershipTenant(ctx, w, d.TenantID); err != nil {
		return zero, err
	}
	if _, err := lockDirectoryMembershipOwner(ctx, w, d, current.Version, current.CredentialVersion); err != nil {
		return zero, err
	}
	if err := r.RequireCredentialAuthority(ctx, w, owner, current); err != nil {
		return zero, err
	}
	if err := requireProviderDeletionMembershipSource(ctx, w, s.retirementScope()); err != nil {
		return zero, err
	}
	member, err := r.requireSSOProviderMembershipSourceMember(ctx, w, s)
	if err != nil {
		return zero, err
	}
	update := DirectoryMembershipUpdate{state: &directoryMembershipUpdateState{input: DirectoryMembershipInput{Source: d, ExpectedVersion: s.ExpectedVersion, Action: DirectoryMembershipWithdraw}}}
	if err := requireProviderDeletionMembershipContribution(ctx, w, update, s.MemberVersion, s.ExpectedVersion, true); err != nil {
		return zero, err
	}
	if err := owner.RequireSSOProviderDeletionDirectoryMembershipRemovalPolicy(ctx, w, command, s); err != nil {
		return zero, err
	}
	if err := persistDirectoryMembershipGrant(ctx, w, update, s.MemberVersion); err != nil {
		return zero, err
	}
	if err := requireActiveProviderMembershipSourcePeer(ctx, w, s); err != nil {
		return zero, err
	}
	effect := directoryMembershipEffectState{work: w, command: command, update: update.state, member: member,
		organizationVersion: current.Version, contributionMember: s.MemberVersion}
	return SSOProviderDeletionDirectoryMembershipSourceRetirementResult{Version: s.ExpectedVersion + 1,
		state: &providerDeletionMembershipRemovalState{effect: effect, scope: s, current: current}}, nil
}

// RequireSSOProviderDirectoryMembershipSourceRetirement rechecks the original
// Work's inactive contribution, unchanged current member and authority, remaining
// active source and retained policy. The exact original operator observation is
// required, with its unchanged deadline checked after lock waits. This proves no
// last-source removal, independent-survivor permission or consumer exhaustion.
func (r *Repository) RequireSSOProviderDirectoryMembershipSourceRetirement(ctx context.Context, w kernel.Work, owner SSOProviderDeletionDirectoryMembershipRemovalContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipRemovalScope, current organization.CredentialAuthorityObservation, result SSOProviderDeletionDirectoryMembershipSourceRetirementResult) error {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() {
		return organization.ErrInvalidInput
	}
	if err := requireSSOProviderMembershipSourceBinding(ctx, w, owner, command, s, current); err != nil {
		return err
	}
	state := result.state
	if state == nil || state.scope != s || state.current != current || state.effect.work != w || state.effect.command != command ||
		result.Version != s.ExpectedVersion+1 || state.effect.organizationVersion != current.Version {
		return identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	if err := r.RequireCredentialAuthority(ctx, w, owner, current); err != nil {
		return err
	}
	if err := requireProviderDeletionMembershipSource(ctx, w, s.retirementScope()); err != nil {
		return err
	}
	member, err := r.requireSSOProviderMembershipSourceMember(ctx, w, s)
	if err != nil {
		return err
	}
	if member != state.effect.member {
		return identity.ForbiddenError{}
	}
	if err := requireProviderDeletionMembershipContribution(ctx, w, DirectoryMembershipUpdate{state: state.effect.update}, s.MemberVersion, result.Version, false); err != nil {
		return err
	}
	if err := requireActiveProviderMembershipSourcePeer(ctx, w, s); err != nil {
		return err
	}
	if err := owner.RequireSSOProviderDeletionDirectoryMembershipRemovalPolicy(ctx, w, command, s); err != nil {
		return err
	}
	return r.RequireCredentialAuthority(ctx, w, owner, current)
}

func requireSSOProviderMembershipSourceBinding(ctx context.Context, w kernel.Work, owner SSOProviderDeletionDirectoryMembershipRemovalContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipRemovalScope, current organization.CredentialAuthorityObservation) error {
	return requireSSOProviderMembershipPolicyBinding(ctx, w, owner, command, s, current,
		SSOProviderDeletionDirectoryMembershipSourceRetirementDescriptor(), SSOProviderDeletionDirectoryMembershipSourceRetirementOperation(), SSOProviderDeletionDirectoryMembershipSourceRetirementTransition(s))
}

func (r *Repository) requireSSOProviderMembershipSourceMember(ctx context.Context, w kernel.Work, s SSOProviderDeletionDirectoryMembershipRemovalScope) (organization.Member, error) {
	d := s.Source
	member, err := readMember(ctx, w, d.TenantID, d.OrganizationID, d.UserID)
	if err != nil {
		return organization.Member{}, err
	}
	if member.Version != s.MemberVersion || !member.Active || member.Role != organization.RoleMember {
		return organization.Member{}, identity.ForbiddenError{}
	}
	scoped, err := OrganizationAuthorityScope(d.TenantID, d.OrganizationID, d.UserID)
	if err != nil {
		return organization.Member{}, err
	}
	if err := authority.RequireAuthority(ctx, w, scoped, member.AuthorizationVersion, r.maximum); err != nil {
		return organization.Member{}, authorityError(err)
	}
	return member, nil
}

func requireActiveProviderMembershipSourcePeer(ctx context.Context, w kernel.Work, s SSOProviderDeletionDirectoryMembershipRemovalScope) error {
	// The exact selected successor was checked inactive first. Under the same
	// canonical owner locks, this existing active-prefix probe can only find a
	// different current contribution; no inventory scan or peer policy is implied.
	active, err := hasDirectoryMembershipGrant(ctx, w, s.Source, s.MemberVersion)
	if err != nil {
		return err
	}
	if !active {
		return identity.ForbiddenError{}
	}
	return nil
}
