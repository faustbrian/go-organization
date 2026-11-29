package postgres

import (
	"context"
	"encoding/base64"
	"math"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDeletionDirectoryTeamGrantRetirementScope identifies one retained
// directory-team contribution in an admitted provider deletion. It grants no
// authentication, provider or cascade authority. The SSO owner must fence the
// current cascade generation and deletion policy in the same Work.
type SSOProviderDeletionDirectoryTeamGrantRetirementScope struct {
	// Scope is the complete, case-sensitive organization-owned contribution key.
	Scope DirectoryTeamGrantScope
	// CascadeID is the original admitted provider deletion.
	CascadeID identity.CascadeID
	// CascadeGeneration is that deletion's frozen consumer generation.
	CascadeGeneration uint64
	// SourceGeneration is the permanent inactive provider-source successor.
	SourceGeneration uint64
	// MappingVersion is the permanent provider-source mapping version.
	MappingVersion uint64
	// ExpectedVersion is the exact active contribution's current version.
	ExpectedVersion uint64
}

// SSOProviderDeletionDirectoryTeamGrantRetirementResult describes only the
// exact inactive contribution successor, not provider-wide exhaustion, erasure
// or consumer acknowledgement. Recover unknown outcomes through the invoking
// native coordinator's original journal, never from the current grant state.
type SSOProviderDeletionDirectoryTeamGrantRetirementResult struct {
	// Version is the retained inactive contribution's resulting source version.
	Version uint64
}

// SSOProviderDeletionDirectoryTeamGrantRetirementOperation selects the narrow
// human-operated SSO deletion command. Its RecordID is Scope.RecordID(), so
// sibling contributions retain independent lifecycle version streams. The
// admitted cascade ID and generation remain bound in immutable fields.
func SSOProviderDeletionDirectoryTeamGrantRetirementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.retire-directory-team-grant",
		SchemaID: "sso-provider-deletion-directory-team-grant-retirement-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOProviderDeletionDirectoryTeamGrantRetirementDescriptor identifies the SSO
// contributor responsible for current deletion admission and the final fence.
func SSOProviderDeletionDirectoryTeamGrantRetirementDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-directory-team-grant-retirement", Version: 1}
}

// Transition describes the contribution successor only. Invalid scopes return
// a zero plan; no provider, team, member or organization version is advanced.
func (s SSOProviderDeletionDirectoryTeamGrantRetirementScope) Transition() kernel.LifecyclePlan {
	if !s.valid() {
		return kernel.LifecyclePlan{}
	}
	return kernel.LifecyclePlan{EventType: "organization.provider_directory_team_grant.retired.v1", BeforeVersion: s.ExpectedVersion, AfterVersion: s.ExpectedVersion + 1}
}

func (s SSOProviderDeletionDirectoryTeamGrantRetirementScope) valid() bool {
	_, err := identity.ParseCascadeID(string(s.CascadeID))
	return err == nil && s.Scope.validate() && s.CascadeGeneration > 0 && s.SourceGeneration > 0 &&
		s.MappingVersion > 0 && s.ExpectedVersion > 0 && s.ExpectedVersion < math.MaxUint64
}

// Fields binds the complete source key and deletion checkpoint to the original
// immutable command. Additional SSO authority fields may coexist.
func (s SSOProviderDeletionDirectoryTeamGrantRetirementScope) Fields() ([]identity.FeatureField, error) {
	if !s.valid() {
		return nil, organization.ErrInvalidInput
	}
	return []identity.FeatureField{
		{Name: "provider.directory-team-retirement-tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.TenantID)}},
		{Name: "provider.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.OrganizationID)}},
		{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.ProviderID)}},
		{Name: "provider.deletion-cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.CascadeID)}},
		{Name: "provider.deletion-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.CascadeGeneration}},
		{Name: "provider.role-source-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.SourceGeneration}},
		{Name: "provider.role-mapping-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.MappingVersion}},
		{Name: "provider.directory-team-connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.ConnectionID)}},
		{Name: "provider.directory-team-group", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.GroupID)}},
		{Name: "provider.directory-team-team", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.TeamID)}},
		{Name: "provider.directory-team-user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.Scope.UserID)}},
		{Name: "provider.directory-team-grant-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.ExpectedVersion}},
	}, nil
}

func matchesSSOProviderDirectoryTeamGrantRetirementCommand(command identity.Command, s SSOProviderDeletionDirectoryTeamGrantRetirementScope) bool {
	want, err := s.Fields()
	recordID, recordErr := s.Scope.RecordID()
	spec, ok := command.Feature()
	if err != nil || recordErr != nil || !ok || spec.Operation != SSOProviderDeletionDirectoryTeamGrantRetirementOperation() ||
		spec.Binding.TenantID != s.Scope.TenantID || spec.Binding.RecordID != recordID ||
		spec.Binding.UserID == "" || spec.Binding.ActorKind != authorization.SubjectUser || spec.Binding.ActorID != identity.ActorID(spec.Binding.UserID) {
		return false
	}
	for _, field := range want {
		found := false
		for _, actual := range spec.Fields {
			if actual.Name == field.Name {
				if found || !reflect.DeepEqual(actual.Value, field.Value) {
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

// RetireSSOProviderDirectoryTeamGrant retires one exact active contribution in
// the authenticated SSO deletion owner's borrowed same-primary Apply Work.
// Install DirectoryTeamGrantMigrationSource and the permanent source deletion
// projection migrations before use. Call after native identity/session locks
// and current SSO deletion admission; abort the original Work on every error.
// The owner must call RequireSSOProviderDirectoryTeamGrantRetirement in its
// original CheckFeatureCommit and separately retain provider/cascade/hold/policy
// fences. The original operator authority observation is never refreshed here.
//
// Only active and source version change. Role history, local teams/members,
// direct roles and every other contribution remain untouched. Existing role
// reads require an active same-version linked contribution, so retained role
// rows lose eligibility. Legal holds permit this non-erasing retirement. No
// transaction, journal, cursor or acknowledgement is created here.
func (r *Repository) RetireSSOProviderDirectoryTeamGrant(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command,
	s SSOProviderDeletionDirectoryTeamGrantRetirementScope, current organization.CredentialAuthorityObservation,
) (SSOProviderDeletionDirectoryTeamGrantRetirementResult, error) {
	var zero SSOProviderDeletionDirectoryTeamGrantRetirementResult
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() {
		return zero, organization.ErrInvalidInput
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	if err := r.requireSSOProviderDirectoryTeamGrantRetirementAuthority(ctx, w, owner, command, s, current); err != nil {
		return zero, err
	}
	if err := requireSSOProviderDirectoryTeamRetirementSource(ctx, w, s); err != nil {
		return zero, err
	}
	if err := requireSSOProviderDirectoryTeamRetirementGrant(ctx, w, s.Scope, s.ExpectedVersion, true); err != nil {
		return zero, err
	}
	args := append(ssoProviderDirectoryTeamRetirementArgs(s.Scope), strconv.FormatUint(s.ExpectedVersion, 10))
	count, err := w.Exec(ctx, retireSSOProviderDirectoryTeamGrantSQL, args...)
	if err != nil {
		return zero, err
	}
	if count != 1 {
		return zero, identity.ConflictError{}
	}
	return SSOProviderDeletionDirectoryTeamGrantRetirementResult{Version: s.ExpectedVersion + 1}, nil
}

// RequireSSOProviderDirectoryTeamGrantRetirement checks the exact inactive
// successor and permanent source tombstone during the owner's original final
// commit phase. It preserves and rechecks the original operator observation
// after lock waits rather than renewing its freshness or proving another
// command's outcome. The SSO owner still owns live cascade and policy authority.
func (r *Repository) RequireSSOProviderDirectoryTeamGrantRetirement(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command,
	s SSOProviderDeletionDirectoryTeamGrantRetirementScope, current organization.CredentialAuthorityObservation,
) error {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() {
		return organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	if err := r.requireSSOProviderDirectoryTeamGrantRetirementAuthority(ctx, w, owner, command, s, current); err != nil {
		return err
	}
	if err := requireSSOProviderDirectoryTeamRetirementSource(ctx, w, s); err != nil {
		return err
	}
	if err := requireSSOProviderDirectoryTeamRetirementGrant(ctx, w, s.Scope, s.ExpectedVersion+1, false); err != nil {
		return err
	}
	return r.RequireCredentialAuthority(ctx, w, owner, current)
}

func (r *Repository) requireSSOProviderDirectoryTeamGrantRetirementAuthority(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command,
	s SSOProviderDeletionDirectoryTeamGrantRetirementScope, current organization.CredentialAuthorityObservation,
) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, registration, lifecycle, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	_, final := owner.(kernel.FeatureCommitContributor)
	if err != nil || !ok || !final || registration.Contributor != SSOProviderDeletionDirectoryTeamGrantRetirementDescriptor() ||
		registration.Operation != SSOProviderDeletionDirectoryTeamGrantRetirementOperation() || lifecycle != s.Transition() || spec.Binding != binding ||
		!matchesSSOProviderDirectoryTeamGrantRetirementCommand(command, s) || current.TenantID != s.Scope.TenantID ||
		current.OrganizationID != s.Scope.OrganizationID || current.Actor.UserID != binding.UserID {
		return identity.ForbiddenError{}
	}
	return r.RequireCredentialAuthority(ctx, w, owner, current)
}

func ssoProviderDirectoryTeamRetirementArgs(s DirectoryTeamGrantScope) []any {
	return []any{string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID), string(s.GroupID), string(s.TeamID), string(s.UserID)}
}

func requireSSOProviderDirectoryTeamRetirementSource(ctx context.Context, w kernel.Work, s SSOProviderDeletionDirectoryTeamGrantRetirementScope) error {
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
	rows, err := w.Query(ctx, lockSSOProviderDirectoryTeamRetirementSourceSQL, string(s.Scope.TenantID), string(s.Scope.OrganizationID), string(s.Scope.ProviderID), raw)
	var generation, mapping string
	if err := one(rows, err, &generation, &mapping); err != nil {
		return err
	}
	if generation != strconv.FormatUint(s.SourceGeneration, 10) || mapping != strconv.FormatUint(s.MappingVersion, 10) {
		return identity.ForbiddenError{}
	}
	return nil
}

func requireSSOProviderDirectoryTeamRetirementGrant(ctx context.Context, w kernel.Work, s DirectoryTeamGrantScope, version uint64, active bool) error {
	rows, err := w.Query(ctx, lockSSOProviderDirectoryTeamRetirementGrantSQL, ssoProviderDirectoryTeamRetirementArgs(s)...)
	var actualVersion string
	var actualActive bool
	if err := one(rows, err, &actualVersion, &actualActive); err != nil {
		return err
	}
	if actualVersion != strconv.FormatUint(version, 10) || actualActive != active {
		return identity.ConflictError{}
	}
	return nil
}

// The retained source stores source generation and mapping version, not cascade
// generation. The SSO owner must fence the latter; command fields bind it here.
const lockSSOProviderDirectoryTeamRetirementSourceSQL = `SELECT generation::text,mapping_version::text
FROM organization.provider_role_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
AND deletion_cascade_id=$4 AND NOT active FOR SHARE`

const lockSSOProviderDirectoryTeamRetirementGrantSQL = `SELECT version::text,active
FROM organization.directory_team_grants WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3
AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7 FOR UPDATE`

const retireSSOProviderDirectoryTeamGrantSQL = `UPDATE organization.directory_team_grants SET active=false,version=version+1
WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7
AND active AND version=$8::numeric`
