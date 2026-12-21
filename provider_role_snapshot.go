package organization

import (
	"encoding/json"
	"time"
)

// ProviderRoleTimeEvidence is the optional, sealed snapshot-time variant of a
// provider-role replacement. The existing issuer-assertion variant remains in
// ProviderRoleGrantInput.AssertedAt for wire compatibility. Admit exactly one.
// These values describe trusted owner input; they confer no role authority.
//
//sumtype:decl
type ProviderRoleTimeEvidence interface {
	providerRoleTimeEvidence()
}

// OAuth2ProviderRoleSnapshotSpec selects a provider-attested identity endpoint
// contract whose authenticated response includes the complete role snapshot and
// its canonical Unix-seconds time. EndpointContractID identifies that explicit
// deployment contract, not an arbitrary endpoint URL or updated_at claim.
// SnapshotAt is positive UTC time with no fractional seconds. PolicyVersion
// identifies the selected nonzero contract policy; none of these fields proves
// that an endpoint was authenticated or that a provider supports the contract.
type OAuth2ProviderRoleSnapshotSpec struct {
	EndpointContractID ID
	PolicyVersion      uint64
	SnapshotAt         time.Time
}

// OAuth2ProviderRoleSnapshot is an immutable comparable snapshot-time value,
// distinct from issuer assertion time and callback observation time. Its zero
// value is invalid. The federation owner must validate the selected endpoint
// contract and preserve this original evidence across retries. Construction
// performs no I/O, verifies no provider, and grants no membership or roles.
type OAuth2ProviderRoleSnapshot struct {
	value OAuth2ProviderRoleSnapshotSpec
}

// OAuth2ProviderRoleGrantSet is an explicitly selected immutable replacement
// carrying OAuth2 snapshot-time evidence. It is not assignable or convertible
// to the legacy ProviderRoleGrantSet accepted by issuer-only native writers.
// Its zero value is invalid. A native snapshot-aware owner must independently
// persist and fence this evidence before using it in an authorized replacement.
type OAuth2ProviderRoleGrantSet struct{ snapshotInput ProviderRoleGrantInput }

// NewOAuth2ProviderRoleGrantSet validates and snapshots a complete custom-role
// replacement with exactly one valid OAuth2 snapshot and zero AssertedAt. The
// shared scope, role-set and original-flow rules match the issuer profile, but
// this distinct type cannot select existing issuer-only native persistence.
func NewOAuth2ProviderRoleGrantSet(input ProviderRoleGrantInput) (OAuth2ProviderRoleGrantSet, error) {
	if input.TimeEvidence == nil {
		return OAuth2ProviderRoleGrantSet{}, ErrInvalidInput
	}
	input, err := snapshotProviderRoleGrantInput(input)
	if err != nil {
		return OAuth2ProviderRoleGrantSet{}, err
	}
	return OAuth2ProviderRoleGrantSet{snapshotInput: input}, nil
}

// Value returns the exact snapshot-time variant and detached sorted role IDs.
// The zero value returns false and cannot be treated as an empty withdrawal.
// Passing the returned input to NewProviderRoleGrantSet is always rejected.
func (s OAuth2ProviderRoleGrantSet) Value() (ProviderRoleGrantInput, bool) {
	return providerRoleGrantValue(s.snapshotInput)
}

// CheckReplacement compares only the same selected snapshot profile. It retains
// scope, member/mapping and strictly newer original-flow fences, and rejects
// endpoint-contract changes, policy regression and older snapshot timestamps.
// Equal snapshot times require a distinct newer flow. Native callers must hold
// the original write fence; this comparison grants no mutation authority.
func (s OAuth2ProviderRoleGrantSet) CheckReplacement(previous OAuth2ProviderRoleGrantSet) error {
	return checkProviderRoleGrantReplacement(s.snapshotInput, previous.snapshotInput)
}

// NewOAuth2ProviderRoleSnapshot validates and copies an explicitly selected
// role-bearing endpoint snapshot. It canonicalizes the location to UTC but
// rejects fractional seconds rather than rounding or truncating them.
func NewOAuth2ProviderRoleSnapshot(input OAuth2ProviderRoleSnapshotSpec) (OAuth2ProviderRoleSnapshot, error) {
	input.SnapshotAt = input.SnapshotAt.UTC()
	if !safeID(string(input.EndpointContractID)) || input.PolicyVersion == 0 ||
		!providerRoleGrantTime(input.SnapshotAt) || input.SnapshotAt.Unix() <= 0 || input.SnapshotAt.Nanosecond() != 0 {
		return OAuth2ProviderRoleSnapshot{}, ErrInvalidInput
	}
	return OAuth2ProviderRoleSnapshot{value: input}, nil
}

func (OAuth2ProviderRoleSnapshot) providerRoleTimeEvidence() {}

// Value returns a detached comparable copy of the exact selected contract,
// policy and original snapshot time. Zero returns false, not missing evidence.
func (e OAuth2ProviderRoleSnapshot) Value() (OAuth2ProviderRoleSnapshotSpec, bool) {
	if e.value.EndpointContractID == "" {
		return OAuth2ProviderRoleSnapshotSpec{}, false
	}
	return e.value, true
}

// MarshalJSON retains the distinct evidence kind and exact selected contract.
// This does not select a native persistence profile or change issuer encoding.
func (e OAuth2ProviderRoleSnapshot) MarshalJSON() ([]byte, error) {
	value, valid := e.Value()
	if !valid {
		return nil, ErrInvalidInput
	}
	return json.Marshal(struct {
		Kind string
		OAuth2ProviderRoleSnapshotSpec
	}{"oauth2-provider-role-snapshot", value})
}

func providerRoleGrantTimeEvidenceValid(input ProviderRoleGrantInput) bool {
	switch evidence := input.TimeEvidence.(type) {
	case nil:
		return providerRoleGrantTime(input.AssertedAt)
	case OAuth2ProviderRoleSnapshot:
		_, valid := evidence.Value()
		return input.AssertedAt.IsZero() && valid
	}
	// Pointers and external embeddings cannot substitute mutable or unknown
	// evidence for the constructor's immutable value.
	return false
}

func providerRoleGrantTimeReplaces(next, previous ProviderRoleGrantInput) bool {
	switch evidence := next.TimeEvidence.(type) {
	case nil:
		return previous.TimeEvidence == nil && !next.AssertedAt.Before(previous.AssertedAt)
	case OAuth2ProviderRoleSnapshot:
		prior, ok := previous.TimeEvidence.(OAuth2ProviderRoleSnapshot)
		if !ok {
			return false
		}
		return evidence.value.EndpointContractID == prior.value.EndpointContractID &&
			evidence.value.PolicyVersion >= prior.value.PolicyVersion &&
			!evidence.value.SnapshotAt.Before(prior.value.SnapshotAt)
	}
	return false
}
