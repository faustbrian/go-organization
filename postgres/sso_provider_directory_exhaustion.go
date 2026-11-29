package postgres

import (
	"context"
	"encoding/base64"
	"reflect"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// SSOProviderDirectoryExhaustionOperation identifies the original SSO
// directory-settlement command. The organization adapter verifies only its
// own active-grant exhaustion; the SSO owner controls consumer settlement.
func SSOProviderDirectoryExhaustionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.apply-scim-organization-ack",
		SchemaID: "sso-provider-deletion-apply-scim-organization-ack-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
}

// SSOProviderDirectoryExhaustionDescriptor is the native SSO owner responsible
// for current session, provider lifecycle and exact consumer authority.
func SSOProviderDirectoryExhaustionDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-apply-scim-organization-ack", Version: 1}
}

// SSOProviderDirectoryExhaustionTransition identifies the SSO settlement's
// lifecycle plan. The read below neither applies nor publishes this plan.
func SSOProviderDirectoryExhaustionTransition() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "sso.provider_scim_organization.applied.v1", AfterVersion: 1}
}

// ExhaustionFields binds the exact owner source and original consumer generation
// for use in the native command. RecordID must be this scope's CascadeID.
// These fields do not establish authorization, provenance or exhaustion.
func (s SSOProviderDirectoryInventoryScope) ExhaustionFields(generation uint64) ([]identity.FeatureField, error) {
	if !s.valid() || generation == 0 {
		return nil, organization.ErrInvalidInput
	}
	str := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	num := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return []identity.FeatureField{str("provider.scim-organization-tenant", string(s.TenantID)), str("provider.organization", string(s.OrganizationID)),
		str("provider.id", string(s.ProviderID)), str("provider.deletion-cascade", string(s.CascadeID)), num("provider.deletion-generation", generation),
		num("provider.role-source-generation", s.SourceGeneration), num("provider.role-mapping-version", s.MappingVersion)}, nil
}

// RequireSSOProviderDirectoryInventoryExhausted checks both active grant tails
// in the original registered SSO Work. Invoke after the identity and session
// fences, before taking any organization SHARE or provider locks. This acquires
// the organization writer lock incompatible with legacy writers' commit-time
// inventory fence. It rejects missing guards or invalid indexes; an empty
// detached observation cannot replace it. Invoke in Apply and final commit and
// abort the original Work on every error.
//
// The adapter does not mutate grants, advance the organization, or sign or
// apply a consumer acknowledgement. The SSO owner must still bind the original
// deletion, its consumer contract, and any other settlement prerequisites.
func (r *Repository) RequireSSOProviderDirectoryInventoryExhausted(ctx context.Context, w kernel.Work,
	owner kernel.FeatureExecutionContributor, command identity.Command, s SSOProviderDirectoryInventoryScope, generation uint64,
	current organization.CredentialAuthorityObservation,
) error {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !s.valid() || generation == 0 {
		return organization.ErrInvalidInput
	}
	if err := requireDirectoryExhaustionBinding(ctx, w, owner, command, s, generation, current); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	// The grant fence locks this organization at commit. A tenant membership
	// mutex is unnecessary and may insert a row for imported organizations.
	ownerScope := DirectoryMembershipSource{TenantID: s.TenantID, OrganizationID: s.OrganizationID}
	if _, err := lockDirectoryMembershipOwner(ctx, w, ownerScope, current.Version, current.CredentialVersion); err != nil {
		return err
	}
	if err := r.RequireCredentialAuthority(ctx, w, owner, current); err != nil {
		return err
	}
	var installed bool
	rows, err := w.Query(ctx, requireProviderDirectoryInventoryInstallationSQL)
	if err := one(rows, err, &installed); err != nil {
		return err
	}
	if !installed {
		return identity.UnavailableError{}
	}
	raw, _ := base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
	var present int
	rows, err = w.Query(ctx, selectProviderDirectoryInventorySourceSQL, string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), raw,
		strconv.FormatUint(s.SourceGeneration, 10), strconv.FormatUint(s.MappingVersion, 10))
	if err := one(rows, err, &present); err != nil {
		return err
	}
	for _, query := range []string{selectProviderDirectoryTeamInventorySQL, selectProviderDirectoryMembershipInventorySQL} {
		if err := requireEmptyProviderDirectoryTail(ctx, w, query, s); err != nil {
			return err
		}
	}
	return r.RequireCredentialAuthority(ctx, w, owner, current)
}

func requireEmptyProviderDirectoryTail(ctx context.Context, w kernel.Work, query string, s SSOProviderDirectoryInventoryScope) error {
	rows, err := w.Query(ctx, query, string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), int64(1))
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return identity.ConflictError{}
	}
	return rows.Err()
}

func requireDirectoryExhaustionBinding(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command,
	s SSOProviderDirectoryInventoryScope, generation uint64, current organization.CredentialAuthorityObservation,
) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	b, registration, lifecycle, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	_, final := owner.(kernel.FeatureCommitContributor)
	op := SSOProviderDirectoryExhaustionOperation()
	if err != nil || !ok || !final || registration.Contributor != SSOProviderDirectoryExhaustionDescriptor() || registration.Operation != op ||
		spec.Operation != op || spec.Binding != b || lifecycle != SSOProviderDirectoryExhaustionTransition() ||
		b.TenantID != s.TenantID || b.RecordID != string(s.CascadeID) || b.UserID == "" || b.ActorKind != authorization.SubjectUser ||
		b.ActorID != identity.ActorID(b.UserID) || current.Actor.UserID != b.UserID || current.TenantID != s.TenantID || current.OrganizationID != s.OrganizationID {
		return identity.ForbiddenError{}
	}
	want, err := s.ExhaustionFields(generation)
	if err != nil {
		return err
	}
	for _, field := range want {
		found := false
		for _, actual := range spec.Fields {
			if actual.Name == field.Name {
				if found || !reflect.DeepEqual(actual.Value, field.Value) {
					return identity.ForbiddenError{}
				}
				found = true
			}
		}
		if !found {
			return identity.ForbiddenError{}
		}
	}
	return nil
}

// A missing or disabled fence cannot protect a positive empty observation.
// The named partial indexes must also be ready; an invalid concurrent build
// must not silently turn the locked availability check into a history scan.
const requireProviderDirectoryInventoryInstallationSQL = `SELECT
 pg_catalog.current_setting('session_replication_role') = 'origin'
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass('organization.directory_membership_grants')
 AND t.tgname='organization_directory_membership_provider_inventory_guard' AND NOT t.tgisinternal
 AND t.tgenabled='O' AND t.tgtype=29 AND t.tgdeferrable AND t.tginitdeferred
 AND t.tgfoid=pg_catalog.to_regprocedure('organization.guard_directory_provider_inventory()'))
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass('organization.directory_team_grants')
 AND t.tgname='organization_directory_team_provider_inventory_guard' AND NOT t.tgisinternal
 AND t.tgenabled='O' AND t.tgtype=29 AND t.tgdeferrable AND t.tginitdeferred
 AND t.tgfoid=pg_catalog.to_regprocedure('organization.guard_directory_provider_inventory()'))
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indrelid=pg_catalog.to_regclass('organization.directory_membership_grants')
 AND i.indexrelid=pg_catalog.to_regclass('organization.organization_directory_membership_provider_inventory')
 AND i.indisvalid AND i.indisready AND i.indpred IS NOT NULL)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_index i
 WHERE i.indrelid=pg_catalog.to_regclass('organization.directory_team_grants')
 AND i.indexrelid=pg_catalog.to_regclass('organization.organization_directory_team_provider_inventory')
 AND i.indisvalid AND i.indisready AND i.indpred IS NOT NULL)`
