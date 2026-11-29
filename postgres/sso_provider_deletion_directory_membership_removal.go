package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"reflect"
	"strconv"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDeletionDirectoryMembershipRemovalScope selects the last current
// contribution to an ordinary member. The SCIM connection and resource
// versions are distinct from the organization contribution's ExpectedVersion.
// SourceGeneration and MappingVersion bind the permanent provider tombstone.
type SSOProviderDeletionDirectoryMembershipRemovalScope struct {
	Source                                              DirectoryMembershipSource
	MemberVersion, ExpectedVersion                      uint64
	ConnectionVersion, ResourceVersion                  uint64
	CascadeID                                           identity.CascadeID
	CascadeGeneration, SourceGeneration, MappingVersion uint64
}

func (s SSOProviderDeletionDirectoryMembershipRemovalScope) valid() bool {
	_, err := identity.ParseCascadeID(string(s.CascadeID))
	return err == nil && s.Source.validate() && s.MemberVersion > 0 && s.MemberVersion < math.MaxUint64 &&
		s.ExpectedVersion > 0 && s.ExpectedVersion < math.MaxUint64 && s.ConnectionVersion > 0 &&
		s.ResourceVersion > 0 && s.ResourceVersion <= math.MaxInt64 && s.CascadeGeneration > 0 &&
		s.SourceGeneration > 0 && s.MappingVersion > 0
}

// RecordID is the shared retained-SCIM removal correlation for this exact
// contribution incarnation. Invalid scope returns an empty string. The owner
// also binds the deletion and every source version in Fields, not in this ID.
func (s SSOProviderDeletionDirectoryMembershipRemovalScope) RecordID() string {
	if !s.valid() {
		return ""
	}
	d := s.Source
	value := strings.Join([]string{"sso-provider-deletion-managed-membership-removal-v1", string(d.TenantID),
		string(d.OrganizationID), string(d.ProviderID), string(d.ConnectionID), string(d.ResourceID),
		string(d.UserID), strconv.FormatUint(s.MemberVersion, 10)}, "\x00")
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

// SSOProviderDeletionDirectoryMembershipRemovalOperation is the exact native SSO
// operation accepted by the retained SCIM policy and organization mutation.
func SSOProviderDeletionDirectoryMembershipRemovalOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.remove-scim-membership",
		SchemaID: "sso-provider-deletion-scim-membership-removal-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
}

// SSOProviderDeletionDirectoryMembershipRemovalDescriptor identifies the owner
// responsible for authenticating the operator and fencing live deletion policy.
func SSOProviderDeletionDirectoryMembershipRemovalDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-scim-membership-removal", Version: 1}
}

// Transition reports the selected grant's successor, not the member version.
// Invalid scope returns a zero plan.
func (s SSOProviderDeletionDirectoryMembershipRemovalScope) Transition() kernel.LifecyclePlan {
	if !s.valid() {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "organization.provider_directory_membership.removed.v1",
		BeforeVersion: s.ExpectedVersion, AfterVersion: s.ExpectedVersion + 1}
}

// Fields binds the native organization and SCIM selectors in the original Work.
func (s SSOProviderDeletionDirectoryMembershipRemovalScope) Fields() ([]identity.FeatureField, error) {
	if !s.valid() {
		return nil, organization.ErrInvalidInput
	}
	txt := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	num := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	d := s.Source
	return []identity.FeatureField{
		txt("provider.scim-membership-removal-tenant", string(d.TenantID)), txt("provider.organization", string(d.OrganizationID)), txt("provider.id", string(d.ProviderID)),
		txt("provider.deletion-cascade", string(s.CascadeID)), num("provider.deletion-generation", s.CascadeGeneration),
		txt("provider.scim-connection", string(d.ConnectionID)), num("provider.scim-connection-version", s.ConnectionVersion),
		txt("provider.scim-membership-resource", string(d.ResourceID)), txt("provider.scim-membership-user", string(d.UserID)),
		num("provider.scim-membership-resource-version", s.ResourceVersion), num("provider.membership-incarnation", s.MemberVersion),
		num("provider.membership-grant-version", s.ExpectedVersion), num("provider.role-source-generation", s.SourceGeneration), num("provider.role-mapping-version", s.MappingVersion),
	}, nil
}

// SSOProviderDeletionDirectoryMembershipRemovalContributor is the original
// registered SSO owner, not a separately supplied verifier. Its policy method
// must borrow the given Work for the live deletion fence and native retained
// managed SCIM policy read; it must not perform external I/O or extend freshness.
type SSOProviderDeletionDirectoryMembershipRemovalContributor interface {
	kernel.FeatureExecutionContributor
	kernel.FeatureCommitContributor
	RequireSSOProviderDeletionDirectoryMembershipRemovalPolicy(context.Context, kernel.Work, identity.Command, SSOProviderDeletionDirectoryMembershipRemovalScope) error
}

// SSOProviderDeletionDirectoryMembershipRemovalResult is provisional until the
// original SSO coordinator commits. It is not a consumer acknowledgement.
type SSOProviderDeletionDirectoryMembershipRemovalResult struct {
	Version, OrganizationVersion uint64
	state                        *providerDeletionMembershipRemovalState
}

type providerDeletionMembershipRemovalState struct {
	effect  directoryMembershipEffectState
	scope   SSOProviderDeletionDirectoryMembershipRemovalScope
	current organization.CredentialAuthorityObservation
}

// RemoveSSOProviderDirectoryMembership retires one exact last contribution,
// removes effective organization membership and advances its scoped authority.
// It preserves the global User and other memberships. Another active source
// (including an unretired connection of the same provider), a changed member
// incarnation, or denial by the native policy owner aborts the operation.
// Call in the original Apply after the operator's identity/session and
// directory-status locks, before acquiring provider/connection locks. Abort
// that Work on every error and use Require in the original final check.
func (r *Repository) RemoveSSOProviderDirectoryMembership(ctx context.Context, w kernel.Work, owner SSOProviderDeletionDirectoryMembershipRemovalContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipRemovalScope, current organization.CredentialAuthorityObservation) (SSOProviderDeletionDirectoryMembershipRemovalResult, error) {
	var zero SSOProviderDeletionDirectoryMembershipRemovalResult
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() {
		return zero, organization.ErrInvalidInput
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	if err := requireSSOProviderMembershipRemovalBinding(ctx, w, owner, command, s, current); err != nil {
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
	member, err := readMember(ctx, w, d.TenantID, d.OrganizationID, d.UserID)
	if err != nil {
		return zero, err
	}
	if member.Version != s.MemberVersion || !member.Active || member.Role != organization.RoleMember {
		return zero, identity.ForbiddenError{}
	}
	authorityScope, err := OrganizationAuthorityScope(d.TenantID, d.OrganizationID, d.UserID)
	if err != nil {
		return zero, err
	}
	if err := authority.RequireAuthority(ctx, w, authorityScope, member.AuthorizationVersion, r.maximum); err != nil {
		return zero, authorityError(err)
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
	if err := requireNoActiveRemovalContribution(ctx, w, s); err != nil {
		return zero, err
	}
	effect := directoryMembershipEffectState{work: w, command: command, update: update.state, member: member,
		organizationVersion: current.Version, contributionMember: s.MemberVersion}
	if err := r.removeDirectoryMember(ctx, w, authorityScope, &effect); err != nil {
		return zero, err
	}
	return SSOProviderDeletionDirectoryMembershipRemovalResult{Version: s.ExpectedVersion + 1, OrganizationVersion: effect.organizationVersion,
		state: &providerDeletionMembershipRemovalState{effect: effect, scope: s, current: current}}, nil
}

// RequireSSOProviderDirectoryMembershipRemoval binds the original Work and checks
// the exact member, contribution and authorization successors plus the live
// retained policy again. The caller must propagate every error to the original
// coordinator. Only the organization version may advance in the operator's
// original observation; its freshness and member credential are unchanged.
func (r *Repository) RequireSSOProviderDirectoryMembershipRemoval(ctx context.Context, w kernel.Work, owner SSOProviderDeletionDirectoryMembershipRemovalContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipRemovalScope, current organization.CredentialAuthorityObservation, result SSOProviderDeletionDirectoryMembershipRemovalResult) error {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() {
		return organization.ErrInvalidInput
	}
	if err := requireSSOProviderMembershipRemovalBinding(ctx, w, owner, command, s, current); err != nil {
		return err
	}
	state := result.state
	if state == nil || state.scope != s || state.current != current || state.effect.work != w || state.effect.command != command ||
		result.Version != s.ExpectedVersion+1 || result.OrganizationVersion != state.effect.organizationVersion {
		return identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	d := s.Source
	successor := current
	successor.Version = result.OrganizationVersion
	if err := r.RequireCredentialAuthority(ctx, w, owner, successor); err != nil {
		return err
	}
	if err := requireProviderDeletionMembershipSource(ctx, w, s.retirementScope()); err != nil {
		return err
	}
	member, err := readMember(ctx, w, d.TenantID, d.OrganizationID, d.UserID)
	if err != nil {
		return err
	}
	if member != state.effect.member {
		return identity.ForbiddenError{}
	}
	authorityScope, err := OrganizationAuthorityScope(d.TenantID, d.OrganizationID, d.UserID)
	if err != nil {
		return err
	}
	if err := authority.RequireAuthority(ctx, w, authorityScope, member.AuthorizationVersion, r.maximum); err != nil {
		return authorityError(err)
	}
	if err := requireProviderDeletionMembershipContribution(ctx, w, DirectoryMembershipUpdate{state: state.effect.update}, s.MemberVersion, result.Version, false); err != nil {
		return err
	}
	if err := requireNoActiveRemovalContribution(ctx, w, s); err != nil {
		return err
	}
	if err := owner.RequireSSOProviderDeletionDirectoryMembershipRemovalPolicy(ctx, w, command, s); err != nil {
		return err
	}
	return r.RequireCredentialAuthority(ctx, w, owner, successor)
}

func (s SSOProviderDeletionDirectoryMembershipRemovalScope) retirementScope() SSOProviderDeletionDirectoryMembershipGrantRetirementScope {
	return SSOProviderDeletionDirectoryMembershipGrantRetirementScope{Source: s.Source, MemberVersion: s.MemberVersion, ExpectedVersion: s.ExpectedVersion,
		CascadeID: s.CascadeID, CascadeGeneration: s.CascadeGeneration, SourceGeneration: s.SourceGeneration, MappingVersion: s.MappingVersion}
}

func requireNoActiveRemovalContribution(ctx context.Context, w kernel.Work, s SSOProviderDeletionDirectoryMembershipRemovalScope) error {
	active, err := hasDirectoryMembershipGrant(ctx, w, s.Source, s.MemberVersion)
	if err != nil {
		return err
	}
	if active {
		return identity.ForbiddenError{}
	}
	return nil
}

func requireSSOProviderMembershipRemovalBinding(ctx context.Context, w kernel.Work, owner SSOProviderDeletionDirectoryMembershipRemovalContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipRemovalScope, current organization.CredentialAuthorityObservation) error {
	return requireSSOProviderMembershipPolicyBinding(ctx, w, owner, command, s, current,
		SSOProviderDeletionDirectoryMembershipRemovalDescriptor(), SSOProviderDeletionDirectoryMembershipRemovalOperation(), s.Transition())
}

func requireSSOProviderMembershipPolicyBinding(ctx context.Context, w kernel.Work, owner SSOProviderDeletionDirectoryMembershipRemovalContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipRemovalScope, current organization.CredentialAuthorityObservation, descriptor kernel.ContributorDescriptor, op identity.FeatureOperation, transition kernel.LifecyclePlan) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, actualTransition, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	if err != nil || !ok || registration.Contributor != descriptor || registration.Operation != op || spec.Operation != op ||
		spec.Binding != binding || actualTransition != transition || binding.RecordID != s.RecordID() || binding.TenantID != s.Source.TenantID ||
		binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) ||
		current.Actor.UserID != binding.UserID || current.Actor.UserID == s.Source.UserID || current.TenantID != s.Source.TenantID ||
		current.OrganizationID != s.Source.OrganizationID || current.Version == math.MaxUint64 {
		return identity.ForbiddenError{}
	}
	want, err := s.Fields()
	if err != nil {
		return err
	}
	for _, field := range want {
		count := 0
		for _, actual := range spec.Fields {
			if actual.Name == field.Name {
				if !reflect.DeepEqual(actual.Value, field.Value) {
					return identity.ForbiddenError{}
				}
				count++
			}
		}
		if count != 1 {
			return identity.ForbiddenError{}
		}
	}
	return nil
}
