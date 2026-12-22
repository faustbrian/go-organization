package postgres

import (
	"context"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

const providerRoleSnapshotField = "organization.sso-oauth2-provider-role-snapshot"

// providerRoleReplacement keeps the two root values closed while sharing the
// existing grant writer, membership locks and effective-authority transition.
//
//sumtype:decl
type providerRoleReplacement interface {
	providerRoleReplacement()
	Value() (organization.ProviderRoleGrantInput, bool)
	CheckReplacement(providerRoleReplacement) error
}

type issuerProviderRoleReplacement struct {
	grants organization.ProviderRoleGrantSet
}
type snapshotProviderRoleReplacement struct {
	grants organization.OAuth2ProviderRoleGrantSet
}

func (issuerProviderRoleReplacement) providerRoleReplacement()   {}
func (snapshotProviderRoleReplacement) providerRoleReplacement() {}
func (r issuerProviderRoleReplacement) Value() (organization.ProviderRoleGrantInput, bool) {
	return r.grants.Value()
}
func (r snapshotProviderRoleReplacement) Value() (organization.ProviderRoleGrantInput, bool) {
	return r.grants.Value()
}
func (r issuerProviderRoleReplacement) CheckReplacement(previous providerRoleReplacement) error {
	prior, ok := previous.(issuerProviderRoleReplacement)
	if !ok {
		return organization.ErrConflict
	}
	return r.grants.CheckReplacement(prior.grants)
}
func (r snapshotProviderRoleReplacement) CheckReplacement(previous providerRoleReplacement) error {
	prior, ok := previous.(snapshotProviderRoleReplacement)
	if !ok {
		return organization.ErrConflict
	}
	return r.grants.CheckReplacement(prior.grants)
}

// OAuth2ProviderRoleSnapshotUpdate binds only an explicitly selected root
// snapshot grant set to its original existing member and provider generation.
// The distinct opaque type cannot be converted to the issuer-only update. It
// is not proof, current authority, a transaction or a durable result.
type OAuth2ProviderRoleSnapshotUpdate struct{ snapshot *providerRoleGrantUpdateState }

// NewOAuth2ProviderRoleSnapshotUpdate binds exact snapshot evidence and the
// original member observation without I/O. Expected version is the observed
// aggregate or its exact successor. The federation owner must independently
// verify the selected role-bearing endpoint contract and original freshness.
func NewOAuth2ProviderRoleSnapshotUpdate(grants organization.OAuth2ProviderRoleGrantSet, member organization.CredentialAuthorityObservation, generation, expectedOrganizationVersion uint64) (OAuth2ProviderRoleSnapshotUpdate, error) {
	state, err := newProviderRoleGrantUpdateState(snapshotProviderRoleReplacement{grants}, member, generation, expectedOrganizationVersion, "organization.oauth2-provider-role-snapshot.v1\x00")
	return OAuth2ProviderRoleSnapshotUpdate{snapshot: state}, err
}

// PrepareOAuth2ProviderRoleSnapshotUpdate predicts the aggregate revision from
// the retained snapshot profile on primary storage. Install both optional
// snapshot migration steps first. Issuer rows and incompatible evidence are
// rejected; this does not authenticate a caller or renew its observation.
func (r *Repository) PrepareOAuth2ProviderRoleSnapshotUpdate(ctx context.Context, grants organization.OAuth2ProviderRoleGrantSet, member organization.CredentialAuthorityObservation, generation uint64) (OAuth2ProviderRoleSnapshotUpdate, error) {
	if r == nil || r.pool == nil || ctx == nil {
		return OAuth2ProviderRoleSnapshotUpdate{}, organization.ErrInvalidInput
	}
	if _, err := NewOAuth2ProviderRoleSnapshotUpdate(grants, member, generation, member.Version); err != nil {
		return OAuth2ProviderRoleSnapshotUpdate{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	input, _ := grants.Value()
	rows, err := r.pool.Raw().Query(ctx, providerRoleSnapshotSetSQL, providerRoleSnapshotScopeArgs(input.Scope)...)
	if err != nil {
		return OAuth2ProviderRoleSnapshotUpdate{}, storageError(ctx, err)
	}
	defer rows.Close()
	previous, oldGeneration, exists, err := scanOAuth2ProviderRoleSnapshot(rows, nil, input.Scope)
	if err != nil {
		return OAuth2ProviderRoleSnapshotUpdate{}, storageError(ctx, err)
	}
	if exists && (generation < oldGeneration || grants.CheckReplacement(previous) != nil) {
		return OAuth2ProviderRoleSnapshotUpdate{}, organization.ErrConflict
	}
	oldInput, _ := previous.Value()
	expected, err := providerRoleOrganizationVersionInput(member.Version, input, generation, oldInput, oldGeneration, exists)
	if err != nil {
		return OAuth2ProviderRoleSnapshotUpdate{}, err
	}
	return NewOAuth2ProviderRoleSnapshotUpdate(grants, member, generation, expected)
}

// Field returns detached exact intent for the original callback command. This
// field selects no role authority and cannot be used by the legacy update.
func (u OAuth2ProviderRoleSnapshotUpdate) Field() (identity.FeatureField, error) {
	if u.snapshot == nil {
		return identity.FeatureField{}, organization.ErrInvalidInput
	}
	return identity.FeatureField{Name: providerRoleSnapshotField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: slices.Clone(u.snapshot.fingerprint[:])}}, nil
}

// ExpectedOrganizationVersion returns the exact bound aggregate prediction, or
// zero for an invalid update. It does not confer current organization authority.
func (u OAuth2ProviderRoleSnapshotUpdate) ExpectedOrganizationVersion() uint64 {
	if u.snapshot == nil {
		return 0
	}
	return u.snapshot.expectedOrganizationVersion
}

// Format redacts the provider/member tuple, role intent and original evidence.
func (OAuth2ProviderRoleSnapshotUpdate) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.OAuth2ProviderRoleSnapshotUpdate(redacted)"))
}

// ApplyOAuth2ProviderRoleSnapshotUpdate requires the original registered OAuth2
// callback Work/command, exact selected intent and linked account admission.
// It shares existing member/source fences and the grant writer after session
// locks, before organization admission. Propagate every error for whole-Work
// rollback. This creates no account, membership, session or transaction; original
// endpoint policy/proof freshness and final provider checks remain SSO-owned.
func (r *Repository) ApplyOAuth2ProviderRoleSnapshotUpdate(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, update OAuth2ProviderRoleSnapshotUpdate) error {
	return r.applyProviderRoleReplacement(ctx, w, owner, command, update.snapshot, requireOAuth2ProviderRoleGrantAccount, providerRoleSnapshotField)
}

func readProviderRoleReplacement(ctx context.Context, w kernel.Work, scope organization.ProviderRoleGrantScope, desired providerRoleReplacement) (providerRoleReplacement, uint64, bool, error) {
	switch desired.(type) {
	case issuerProviderRoleReplacement:
		set, generation, exists, err := readProviderRoleGrantSet(ctx, w, scope)
		return issuerProviderRoleReplacement{set}, generation, exists, err
	case snapshotProviderRoleReplacement:
		rows, err := w.Query(ctx, providerRoleSnapshotSetSQL, providerRoleSnapshotScopeArgs(scope)...)
		set, generation, exists, err := scanOAuth2ProviderRoleSnapshot(rows, err, scope)
		return snapshotProviderRoleReplacement{set}, generation, exists, err
	}
	return nil, 0, false, organization.ErrInvalidInput
}
