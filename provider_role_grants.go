package organization

import (
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// ProviderRoleGrantScope identifies one provider's custom role grants to one
// member. Application-owned direct and team grants have separate ownership.
type ProviderRoleGrantScope struct {
	TenantID       identity.TenantID
	OrganizationID ID
	UserID         identity.UserID
	ProviderID     ID
}

// ProviderRoleGrantInput describes an authoritative complete provider-owned set.
// Retain the original durable sign-in start time and exactly one time variant:
// the issuer's verified assertion issue time in AssertedAt, or an explicitly
// selected OAuth2 snapshot in TimeEvidence. Neither callback observation time
// nor an arbitrary provider updated_at substitutes for either variant.
// Retries retain the original evidence. A non-nil empty RoleIDs withdraws this
// source's grants. Nil means there is no authoritative replacement, so it is
// rejected. Current membership, provider and role policy must be fenced by the
// transaction owner; these values do not authenticate or authorize a mutation.
type ProviderRoleGrantInput struct {
	Scope                 ProviderRoleGrantScope
	MemberVersion         uint64
	MappingVersion        uint64
	OriginalFlowStartedAt time.Time
	AssertedAt            time.Time
	RoleIDs               []ID
	// TimeEvidence is optional only for the existing issuer-assertion variant.
	// Nil is omitted from JSON to preserve the original issuer encoder exactly.
	TimeEvidence ProviderRoleTimeEvidence `json:",omitempty"`
}

// ProviderRoleGrantSet is the existing immutable issuer-assertion replacement
// value. Its zero value is invalid. It never contains static organization roles
// or OAuth2 snapshot evidence; those require OAuth2ProviderRoleGrantSet.
type ProviderRoleGrantSet struct{ input ProviderRoleGrantInput }

// NewProviderRoleGrantSet validates and snapshots a configuration-mapped set of
// at most 100 distinct custom role IDs using the issuer's verified AssertedAt.
// Any TimeEvidence is rejected so existing issuer-only native owners cannot
// accept an evidence kind they do not persist. It does not interpret provider
// claims, check role definitions, grant roles or write storage.
func NewProviderRoleGrantSet(input ProviderRoleGrantInput) (ProviderRoleGrantSet, error) {
	if input.TimeEvidence != nil {
		return ProviderRoleGrantSet{}, ErrInvalidInput
	}
	input, err := snapshotProviderRoleGrantInput(input)
	if err != nil {
		return ProviderRoleGrantSet{}, err
	}
	return ProviderRoleGrantSet{input: input}, nil
}

func snapshotProviderRoleGrantInput(input ProviderRoleGrantInput) (ProviderRoleGrantInput, error) {
	scope := input.Scope
	if !safeID(string(scope.TenantID)) || !safeID(string(scope.OrganizationID)) ||
		!safeID(string(scope.UserID)) || !safeID(string(scope.ProviderID)) ||
		input.MemberVersion == 0 || input.MappingVersion == 0 {
		return ProviderRoleGrantInput{}, ErrInvalidInput
	}
	// Use PostgreSQL's timestamp precision so a round-trip cannot turn two
	// distinct checkpoint comparisons into equal values or accept a replay.
	input.OriginalFlowStartedAt = input.OriginalFlowStartedAt.UTC()
	input.AssertedAt = input.AssertedAt.UTC()
	if !providerRoleGrantTime(input.OriginalFlowStartedAt) || !providerRoleGrantTimeEvidenceValid(input) ||
		input.RoleIDs == nil || len(input.RoleIDs) > 100 {
		return ProviderRoleGrantInput{}, ErrInvalidInput
	}
	input.RoleIDs = slices.Clone(input.RoleIDs)
	slices.Sort(input.RoleIDs)
	for i, id := range input.RoleIDs {
		if !safeID(string(id)) || Role(id).Valid() || (i > 0 && input.RoleIDs[i-1] == id) {
			return ProviderRoleGrantInput{}, ErrInvalidInput
		}
	}
	return input, nil
}

func providerRoleGrantTime(value time.Time) bool {
	return value.Year() >= 1970 && value.Year() <= 9999 && value.Nanosecond()%1000 == 0
}

// Value returns the original scope and checkpoints plus a detached, sorted role
// set. The zero value returns false; it is not an empty withdrawal.
func (s ProviderRoleGrantSet) Value() (ProviderRoleGrantInput, bool) {
	return providerRoleGrantValue(s.input)
}

func providerRoleGrantValue(input ProviderRoleGrantInput) (ProviderRoleGrantInput, bool) {
	if input.Scope.ProviderID == "" {
		return ProviderRoleGrantInput{}, false
	}
	input.RoleIDs = slices.Clone(input.RoleIDs)
	return input, true
}

// CheckReplacement checks one stored predecessor from the exact same scope.
// It rejects provider, member or tenant substitution, and rejects policy or
// membership regression, older issuer evidence, and an equal/older original
// flow. An equal issuer timestamp is permitted for distinct ordered flows
// because token timestamps can have second precision. The caller must obtain
// the predecessor under its write fence; only durable recovery establishes the
// outcome of replay. A genuinely absent predecessor is handled by the caller.
func (s ProviderRoleGrantSet) CheckReplacement(previous ProviderRoleGrantSet) error {
	return checkProviderRoleGrantReplacement(s.input, previous.input)
}

func checkProviderRoleGrantReplacement(next, previous ProviderRoleGrantInput) error {
	if next.Scope.ProviderID == "" || previous.Scope != next.Scope {
		return ErrInvalidInput
	}
	if next.MemberVersion < previous.MemberVersion || next.MappingVersion < previous.MappingVersion ||
		!next.OriginalFlowStartedAt.After(previous.OriginalFlowStartedAt) || !providerRoleGrantTimeReplaces(next, previous) {
		return ErrConflict
	}
	return nil
}
