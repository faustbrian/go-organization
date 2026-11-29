package postgres

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDeletionDirectoryMembershipGrantSurvivor selects one independently
// active contribution in the selected member incarnation. Its provider must be
// different from the deleted provider: another connection of that provider is
// not surviving authority. Zero selects no survivor and cannot admit retirement
// of a sole active ordinary member's current contribution.
type SSOProviderDeletionDirectoryMembershipGrantSurvivor struct {
	Source DirectoryMembershipSource
	// ExpectedVersion is the exact active surviving contribution version.
	ExpectedVersion uint64
	// SourceGeneration and MappingVersion bind its current active provider row.
	SourceGeneration, MappingVersion uint64
}

// SSOProviderDeletionDirectoryMembershipGrantRetirementScope selects one exact
// active source contribution, not effective membership removal. The SSO owner
// must independently authenticate the human and fence its current provider,
// cascade generation, hold and deletion policy in the same primary Work.
type SSOProviderDeletionDirectoryMembershipGrantRetirementScope struct {
	Source DirectoryMembershipSource
	// MemberVersion is this contribution's incarnation, not a guessed current one.
	MemberVersion uint64
	// ExpectedVersion is the contribution's current source version.
	ExpectedVersion   uint64
	CascadeID         identity.CascadeID
	CascadeGeneration uint64
	// SourceGeneration and MappingVersion identify the permanent source tombstone.
	SourceGeneration, MappingVersion uint64
	// Survivor is required only for an active ordinary current incarnation.
	Survivor SSOProviderDeletionDirectoryMembershipGrantSurvivor
}

// SSOProviderDeletionDirectoryMembershipGrantRetirementResult reports the exact
// provisional source successor and retains opaque original-Work custody for the
// final check. It is not a receipt, acknowledgement or provider-wide result.
// The original native journal alone resolves replay and unknown outcomes.
type SSOProviderDeletionDirectoryMembershipGrantRetirementResult struct {
	Version uint64
	state   *providerDeletionMembershipRetirementState
}

type providerDeletionMembershipRetirementState struct {
	effect  DirectoryMembershipEffect
	scope   SSOProviderDeletionDirectoryMembershipGrantRetirementScope
	current organization.CredentialAuthorityObservation
}

// SSOProviderDeletionDirectoryMembershipGrantRetirementOperation identifies the
// narrow human SSO deletion command. Binding.RecordID must equal Scope.RecordID,
// never the cascade ID; independent contributions retain independent versions.
func SSOProviderDeletionDirectoryMembershipGrantRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.retire-directory-membership-grant", SchemaID: "sso-provider-deletion-directory-membership-grant-retirement-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOProviderDeletionDirectoryMembershipGrantRetirementDescriptor identifies the
// SSO owner responsible for native deletion admission and final policy fences.
func SSOProviderDeletionDirectoryMembershipGrantRetirementDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-directory-membership-grant-retirement", Version: 1}
}

// RecordID canonically identifies this contribution including its incarnation.
// DirectoryMembershipSource.RecordID deliberately omits incarnation for normal
// source commands; reusing it here would collide across retained version streams.
// This pure correlation grants no authority and is stable across source versions.
func (s SSOProviderDeletionDirectoryMembershipGrantRetirementScope) RecordID() (string, error) {
	if !s.Source.validate() || s.MemberVersion == 0 {
		return "", organization.ErrInvalidInput
	}
	wire, err := json.Marshal(struct {
		Source        DirectoryMembershipSource
		MemberVersion uint64
	}{s.Source, s.MemberVersion})
	if err != nil {
		return "", organization.ErrInvalidInput
	}
	digest := directoryMembershipDigest("organization.provider-deletion.membership-contribution.v1", wire)
	return hex.EncodeToString(digest[:]), nil
}

func (s SSOProviderDeletionDirectoryMembershipGrantRetirementScope) valid() bool {
	_, err := identity.ParseCascadeID(string(s.CascadeID))
	if err != nil || !s.Source.validate() || s.MemberVersion == 0 || s.ExpectedVersion == 0 || s.ExpectedVersion == math.MaxUint64 ||
		s.CascadeGeneration == 0 || s.SourceGeneration == 0 || s.MappingVersion == 0 {
		return false
	}
	p := s.Survivor
	if p == (SSOProviderDeletionDirectoryMembershipGrantSurvivor{}) {
		return true
	}
	return p.Source.validate() && p.Source.TenantID == s.Source.TenantID && p.Source.OrganizationID == s.Source.OrganizationID &&
		p.Source.UserID == s.Source.UserID && p.Source.ProviderID != s.Source.ProviderID &&
		p.ExpectedVersion > 0 && p.SourceGeneration > 0 && p.MappingVersion > 0
}

// Transition advances only the selected contribution. Invalid scopes return zero.
func (s SSOProviderDeletionDirectoryMembershipGrantRetirementScope) Transition() kernel.LifecyclePlan {
	if !s.valid() {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "organization.provider_directory_membership_grant.retired.v1", BeforeVersion: s.ExpectedVersion, AfterVersion: s.ExpectedVersion + 1}
}

// Fields binds the exact contribution, deletion and optional survivor to the
// immutable command. Scope metadata never substitutes for native authority.
func (s SSOProviderDeletionDirectoryMembershipGrantRetirementScope) Fields() ([]identity.FeatureField, error) {
	if !s.valid() {
		return nil, organization.ErrInvalidInput
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	f := []identity.FeatureField{
		text("provider.membership-retirement-tenant", string(s.Source.TenantID)), text("provider.organization", string(s.Source.OrganizationID)), text("provider.id", string(s.Source.ProviderID)),
		text("provider.deletion-cascade", string(s.CascadeID)), number("provider.deletion-generation", s.CascadeGeneration), number("provider.role-source-generation", s.SourceGeneration), number("provider.role-mapping-version", s.MappingVersion),
		text("provider.membership-connection", string(s.Source.ConnectionID)), text("provider.membership-user", string(s.Source.UserID)), text("provider.membership-resource", string(s.Source.ResourceID)), number("provider.membership-incarnation", s.MemberVersion), number("provider.membership-grant-version", s.ExpectedVersion),
	}
	peer := s.Survivor
	present := peer != (SSOProviderDeletionDirectoryMembershipGrantSurvivor{})
	f = append(f, identity.FeatureField{Name: "provider.membership-survivor", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: present}})
	if present {
		f = append(f, text("provider.survivor-id", string(peer.Source.ProviderID)), text("provider.survivor-connection", string(peer.Source.ConnectionID)), text("provider.survivor-resource", string(peer.Source.ResourceID)), number("provider.survivor-grant-version", peer.ExpectedVersion), number("provider.survivor-source-generation", peer.SourceGeneration), number("provider.survivor-mapping-version", peer.MappingVersion))
	}
	return f, nil
}

func matchesSSOProviderDirectoryMembershipGrantRetirementCommand(command identity.Command, s SSOProviderDeletionDirectoryMembershipGrantRetirementScope) bool {
	fields, err := s.Fields()
	record, recordErr := s.RecordID()
	spec, ok := command.Feature()
	if err != nil || recordErr != nil || !ok || spec.Operation != SSOProviderDeletionDirectoryMembershipGrantRetirementOperation() ||
		spec.Binding.TenantID != s.Source.TenantID || spec.Binding.RecordID != record || spec.Binding.UserID == "" ||
		spec.Binding.ActorKind != authorization.SubjectUser || spec.Binding.ActorID != identity.ActorID(spec.Binding.UserID) {
		return false
	}
	for _, want := range fields {
		found := false
		for _, actual := range spec.Fields {
			if actual.Name == want.Name {
				if found || !reflect.DeepEqual(actual.Value, want.Value) {
					return false
				}
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// RetireSSOProviderDirectoryMembershipGrant changes only one source activity and
// version when native locked facts prove no effective membership change. A current
// ordinary active member requires the exact active distinct-provider survivor;
// Local attribution and same-provider siblings cannot prove this. A retained old,
// removed or protected-role incarnation needs no survivor. Sole-current-source
// removal is excluded and must use a separately authorized lifecycle command.
//
// Stage after native identity/session locks and SSO directory-status admission,
// BEFORE the SSO owner takes organization SHARE or provider/source locks. This
// method retains canonical tenant and organization locks before its member and
// source fences. The owner must then complete its live provider,
// cascade/hold/policy fence, and pass the returned result to Require in its
// original CheckFeatureCommit. Abort the original Work on every error.
// No global User, actual membership, session, organization/scoped epoch, journal,
// cursor or acknowledgement is changed. Existing source histories are retained.
func (r *Repository) RetireSSOProviderDirectoryMembershipGrant(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipGrantRetirementScope, current organization.CredentialAuthorityObservation) (SSOProviderDeletionDirectoryMembershipGrantRetirementResult, error) {
	var zero SSOProviderDeletionDirectoryMembershipGrantRetirementResult
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() {
		return zero, organization.ErrInvalidInput
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	if err := requireProviderDeletionMembershipBinding(ctx, w, owner, command, s, current); err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	if err := lockMembershipTenant(ctx, w, s.Source.TenantID); err != nil {
		return zero, err
	}
	if _, err := lockDirectoryMembershipOwner(ctx, w, s.Source, current.Version, current.CredentialVersion); err != nil {
		return zero, err
	}
	if err := r.RequireCredentialAuthority(ctx, w, owner, current); err != nil {
		return zero, err
	}
	if err := requireProviderDeletionMembershipSource(ctx, w, s); err != nil {
		return zero, err
	}
	member, err := readMember(ctx, w, s.Source.TenantID, s.Source.OrganizationID, s.Source.UserID)
	if err != nil {
		return zero, err
	}
	if err := r.requireProviderDeletionMembershipPartition(ctx, w, s, member); err != nil {
		return zero, err
	}
	update := DirectoryMembershipUpdate{state: &directoryMembershipUpdateState{input: DirectoryMembershipInput{Source: s.Source, ExpectedVersion: s.ExpectedVersion, Action: DirectoryMembershipWithdraw}}}
	if err := requireProviderDeletionMembershipContribution(ctx, w, update, s.MemberVersion, s.ExpectedVersion, true); err != nil {
		return zero, err
	}
	if err := persistDirectoryMembershipGrant(ctx, w, update, s.MemberVersion); err != nil {
		return zero, err
	}
	effect := DirectoryMembershipEffect{state: &directoryMembershipEffectState{work: w, command: command, update: update.state, member: member, organizationVersion: current.Version, contributionMember: s.MemberVersion}}
	return SSOProviderDeletionDirectoryMembershipGrantRetirementResult{Version: s.ExpectedVersion + 1, state: &providerDeletionMembershipRetirementState{effect: effect, scope: s, current: current}}, nil
}

// RequireSSOProviderDirectoryMembershipGrantRetirement checks the original Work's
// exact inactive successor, unchanged current member, survivor and permanent
// tombstone before commit. It retains the original operator observation and
// rechecks its deadline after lock waits; a renewed observation or foreign result
// is rejected. This does not replace the SSO owner's live cascade/policy fence.
func (r *Repository) RequireSSOProviderDirectoryMembershipGrantRetirement(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipGrantRetirementScope, current organization.CredentialAuthorityObservation, result SSOProviderDeletionDirectoryMembershipGrantRetirementResult) error {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() {
		return organization.ErrInvalidInput
	}
	if err := requireProviderDeletionMembershipBinding(ctx, w, owner, command, s, current); err != nil {
		return err
	}
	if result.state == nil || result.Version != s.ExpectedVersion+1 || result.state.scope != s || result.state.current != current {
		return identity.ForbiddenError{}
	}
	p := result.state.effect.state
	if p == nil || p.work != w || p.command != command {
		return identity.ForbiddenError{}
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	if _, err := lockDirectoryMembershipOwner(ctx, w, s.Source, current.Version, current.CredentialVersion); err != nil {
		return err
	}
	if err := r.RequireCredentialAuthority(ctx, w, owner, current); err != nil {
		return err
	}
	if err := requireProviderDeletionMembershipSource(ctx, w, s); err != nil {
		return err
	}
	member, err := readMember(ctx, w, s.Source.TenantID, s.Source.OrganizationID, s.Source.UserID)
	if err != nil {
		return err
	}
	if member != p.member {
		return identity.ForbiddenError{}
	}
	if err := r.requireProviderDeletionMembershipPartition(ctx, w, s, member); err != nil {
		return err
	}
	if err := requireManagedSCIMMembershipGrant(ctx, w, DirectoryMembershipUpdate{state: p.update}, s.MemberVersion, s.ExpectedVersion+1, false); err != nil {
		return err
	}
	return r.RequireCredentialAuthority(ctx, w, owner, current)
}

func requireProviderDeletionMembershipBinding(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, s SSOProviderDeletionDirectoryMembershipGrantRetirementScope, current organization.CredentialAuthorityObservation) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	b, registration, lifecycle, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	_, final := owner.(kernel.FeatureCommitContributor)
	if err != nil || !ok || !final || registration.Contributor != SSOProviderDeletionDirectoryMembershipGrantRetirementDescriptor() ||
		registration.Operation != SSOProviderDeletionDirectoryMembershipGrantRetirementOperation() || lifecycle != s.Transition() || spec.Binding != b ||
		!matchesSSOProviderDirectoryMembershipGrantRetirementCommand(command, s) || current.TenantID != s.Source.TenantID ||
		current.OrganizationID != s.Source.OrganizationID || current.Actor.UserID != b.UserID {
		return identity.ForbiddenError{}
	}
	return nil
}

func requireProviderDeletionMembershipSource(ctx context.Context, w kernel.Work, s SSOProviderDeletionDirectoryMembershipGrantRetirementScope) error {
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
	rows, err := w.Query(ctx, lockSSOProviderDirectoryTeamRetirementSourceSQL, string(s.Source.TenantID), string(s.Source.OrganizationID), string(s.Source.ProviderID), raw)
	var generation, mapping string
	if err := one(rows, err, &generation, &mapping); err != nil {
		return err
	}
	if generation != strconv.FormatUint(s.SourceGeneration, 10) || mapping != strconv.FormatUint(s.MappingVersion, 10) {
		return identity.ForbiddenError{}
	}
	return nil
}

func requireProviderDeletionMembershipContribution(ctx context.Context, w kernel.Work, u DirectoryMembershipUpdate, incarnation, version uint64, active bool) error {
	s := u.state.input.Source
	rows, err := w.Query(ctx, lockProviderDeletionMembershipContributionSQL, string(s.TenantID), string(s.OrganizationID), string(s.UserID), strconv.FormatUint(incarnation, 10), string(s.ProviderID), string(s.ConnectionID))
	var resource, actualVersion string
	var actualActive bool
	if err := one(rows, err, &resource, &actualVersion, &actualActive); err != nil {
		return err
	}
	if resource != string(s.ResourceID) || actualVersion != strconv.FormatUint(version, 10) || actualActive != active {
		return identity.ForbiddenError{}
	}
	return nil
}

func (r *Repository) requireProviderDeletionMembershipPartition(ctx context.Context, w kernel.Work, s SSOProviderDeletionDirectoryMembershipGrantRetirementScope, member organization.Member) error {
	if member.Version == 0 || !member.Role.Valid() || s.MemberVersion > member.Version {
		return identity.ForbiddenError{}
	}
	scoped, err := OrganizationAuthorityScope(s.Source.TenantID, s.Source.OrganizationID, s.Source.UserID)
	if err != nil {
		return err
	}
	if err := authority.RequireAuthority(ctx, w, scoped, member.AuthorizationVersion, r.maximum); err != nil {
		return authorityError(err)
	}
	if s.MemberVersion < member.Version || !member.Active || member.Role != organization.RoleMember {
		return nil
	}
	peer := s.Survivor
	if peer == (SSOProviderDeletionDirectoryMembershipGrantSurvivor{}) {
		return identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, lockProviderDeletionMembershipSurvivorSourceSQL, string(peer.Source.TenantID), string(peer.Source.OrganizationID), string(peer.Source.ProviderID))
	var generation, mapping string
	if err := one(rows, err, &generation, &mapping); err != nil {
		return err
	}
	if generation != strconv.FormatUint(peer.SourceGeneration, 10) || mapping != strconv.FormatUint(peer.MappingVersion, 10) {
		return identity.ForbiddenError{}
	}
	update := DirectoryMembershipUpdate{state: &directoryMembershipUpdateState{input: DirectoryMembershipInput{Source: peer.Source}}}
	return requireProviderDeletionMembershipContribution(ctx, w, update, s.MemberVersion, peer.ExpectedVersion, true)
}

const lockProviderDeletionMembershipContributionSQL = requireDirectoryMembershipGrantSQL + ` FOR UPDATE`

const lockProviderDeletionMembershipSurvivorSourceSQL = `SELECT generation::text,mapping_version::text
FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
AND active AND deletion_cascade_id IS NULL FOR SHARE`
