package organization

import (
	"slices"

	identity "github.com/faustbrian/go-identity"
)

// CascadeID identifies an admitted organization lifecycle cascade using the
// canonical nonzero 128-bit, 22-character unpadded base64url identity encoding.
// It is correlation, not authority; retain its exact generation with it.
type CascadeID string

// NewCascadeID delegates generation to identity's canonical random-ID owner.
// It preserves identity's redacted entropy error and returns no ID on failure.
// Generating an ID does not admit a cascade or establish any lifecycle state.
func NewCascadeID() (CascadeID, error) {
	id, err := identity.NewCascadeID()
	if err != nil {
		return "", err
	}
	return CascadeID(id), nil
}

// ParseCascadeID accepts only identity's exact canonical nonzero encoding,
// without normalization. Malformed input returns ErrInvalidInput and no ID.
func ParseCascadeID(raw string) (CascadeID, error) {
	id, err := identity.ParseCascadeID(raw)
	if err != nil {
		return "", ErrInvalidInput
	}
	return CascadeID(id), nil
}

// LifecycleCascadeStatus distinguishes the owner's admitted pending cleanup,
// held deletion, terminal state, limited local completion, and unknown outcome.
// Its zero value and unregistered values are invalid. Admission can deny
// authority immediately without establishing asynchronous cleanup or closure.
type LifecycleCascadeStatus uint8

const (
	CascadeArchivePending LifecycleCascadeStatus = iota + 1
	CascadeArchived
	CascadeRestorePending
	CascadeActive
	CascadeDeletionPending
	CascadeArchivedHeld
	CascadeDeleted
	CascadeCompletedLocalWithExternalLimitation
	CascadeUnknown
)

// Valid reports membership in the closed status enum, not lifecycle closure.
func (s LifecycleCascadeStatus) Valid() bool {
	switch s {
	case CascadeArchivePending, CascadeArchived, CascadeRestorePending,
		CascadeActive, CascadeDeletionPending, CascadeArchivedHeld,
		CascadeDeleted, CascadeCompletedLocalWithExternalLimitation, CascadeUnknown:
		return true
	default:
		return false
	}
}

// CascadeExternalLimitationCode is a closed redacted external limitation.
// Unsupported deletion is distinct from pending work or an unknown outcome;
// none of these values grants permission to waive a required consumer.
type CascadeExternalLimitationCode uint8

const (
	CascadeExternalWriteDisablementPending CascadeExternalLimitationCode = iota + 1
	CascadeExternalAuthorityNotRestored
	CascadeExternalDeleteUnsupported
	CascadeExternalOutcomeUnknown
)

// Valid reports membership in the closed limitation-code enum.
func (c CascadeExternalLimitationCode) Valid() bool {
	switch c {
	case CascadeExternalWriteDisablementPending, CascadeExternalAuthorityNotRestored,
		CascadeExternalDeleteUnsupported, CascadeExternalOutcomeUnknown:
		return true
	default:
		return false
	}
}

// CascadeExternalLimitation names one consumer's typed redacted limitation.
// ConsumerID must be a registered consumer identifier, never a provider payload
// or private failure detail. Registration belongs to the owning orchestrator's
// captured manifest; this detached projection checks only bounded ASCII syntax.
type CascadeExternalLimitation struct {
	ConsumerID string
	Code       CascadeExternalLimitationCode
}

// Validate checks 1..128 visible ASCII consumer bytes and a closed code without
// IO or manifest lookup. Success does not establish registration or a waiver.
func (l CascadeExternalLimitation) Validate() error {
	if len(l.ConsumerID) == 0 || len(l.ConsumerID) > 128 || !l.Code.Valid() {
		return ErrInvalidInput
	}
	for i := range l.ConsumerID {
		if l.ConsumerID[i] < 33 || l.ConsumerID[i] > 126 {
			return ErrInvalidInput
		}
	}
	return nil
}

// LifecycleCascadeResult is a detached organization lifecycle observation, not
// an authority, acknowledgement, waiver, worker, or proof of terminalization.
// Only the owner can establish status for the exact admitted ID and generation.
// Pending denial does not imply cleanup completed; unknown and limited outcomes
// are never full deletion. Empty limitations means no known external limitation.
//
// Treat the result as immutable after publication. Clone at ownership boundaries
// to detach ExternalLimitations: ordinary Go assignment shares its backing array.
// Concurrent reads are safe only while neither the result nor that slice changes.
type LifecycleCascadeResult struct {
	CascadeID           CascadeID
	Generation          uint64
	Status              LifecycleCascadeStatus
	ExternalLimitations []CascadeExternalLimitation
}

// Validate checks canonical identity, nonzero generation, closed status, and at
// most 128 limitations unique by consumer/code pair. It rejects misleading full
// deletion and limited completion with unresolved pending or unknown work.
// It does not authenticate owner state, consumer closure, holds, or waivers.
func (r LifecycleCascadeResult) Validate() error {
	if _, err := ParseCascadeID(string(r.CascadeID)); err != nil {
		return err
	}
	if r.Generation == 0 || !r.Status.Valid() || len(r.ExternalLimitations) > 128 {
		return ErrInvalidInput
	}
	if r.Status == CascadeDeleted && len(r.ExternalLimitations) != 0 {
		return ErrInvalidInput
	}
	if r.Status == CascadeCompletedLocalWithExternalLimitation && len(r.ExternalLimitations) == 0 {
		return ErrInvalidInput
	}
	seen := make(map[CascadeExternalLimitation]struct{}, len(r.ExternalLimitations))
	for _, limitation := range r.ExternalLimitations {
		if err := limitation.Validate(); err != nil {
			return err
		}
		if _, duplicate := seen[limitation]; duplicate {
			return ErrInvalidInput
		}
		seen[limitation] = struct{}{}
		// LIFECYCLE_CASCADES permits limited local deletion only for an audited
		// unsupported-external-delete waiver, never an outage or unknown result.
		// The owner must prove the waiver separately; this checks only its shape.
		if r.Status == CascadeCompletedLocalWithExternalLimitation && limitation.Code != CascadeExternalDeleteUnsupported {
			return ErrInvalidInput
		}
	}
	return nil
}

// Clone validates before allocating a bounded caller-owned limitation slice.
// It preserves every field, order, and nil/empty distinction without changing
// lifecycle state. Invalid input returns a zero result and ErrInvalidInput.
// The caller must prevent concurrent mutation while validation and copying run.
func (r LifecycleCascadeResult) Clone() (LifecycleCascadeResult, error) {
	if err := r.Validate(); err != nil {
		return LifecycleCascadeResult{}, err
	}
	r.ExternalLimitations = slices.Clone(r.ExternalLimitations)
	return r, nil
}
