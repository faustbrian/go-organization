package organization

import (
	"context"
	"fmt"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// DeletionPlanQuery is generated only after current session authentication.
// The reader must return current primary organization/owner and original plan
// state, not discover or create another plan from these values.
type DeletionPlanQuery struct {
	Key     DeletionPlanKey
	ActorID identity.UserID
}

// DeletionPlanObservation is a primary projection, never a validity lease or
// closure proof. Nil Cascade means no admission; every admitted pending, held,
// closed or unknown cascade requires original recovery, not another preparation.
type DeletionPlanObservation struct {
	Plan         DeletionPlan
	Organization Organization
	Actor        Member
	OwnerCount   uint64
	State        LifecycleState
	// Hold is the organization's current legal-hold record. Only Unheld
	// admits deletion. Preparation carries any valid record into the input;
	// the native owner refuses Held, and Unknown with ErrHoldUninitialized, as
	// audited terminal outcomes in its locked Work.
	Hold    OrganizationHoldRecord
	Cascade *LifecycleCascadeResult
}

// DeletionPlanReader is the original organization persistence owner's bounded
// current-read port. It creates no alternate plan store or journal. Implementors
// must honor context, preserve exact scope and safely support concurrent reads.
type DeletionPlanReader interface {
	ReadDeletionPlan(context.Context, DeletionPlanQuery) (DeletionPlanObservation, error)
}

// DeletionPreparationConfig explicitly selects the v1 thirty-day profile and
// immutable consumer manifest. Zero disables nothing implicitly: construction
// rejects it. Native registration/required extension checks remain mandatory.
type DeletionPreparationConfig struct {
	Version                                uint64
	ProofAudience, ConsumerManifestVersion string
	Consumers                              []DeletionConsumerContract
}

// DeletionPreparer borrows the existing Service's authentication/current policy
// and original native plan reader. It owns no mutation, journal or goroutine.
type DeletionPreparer struct {
	core   *Service
	reader DeletionPlanReader
	config DeletionPreparationConfig
}

// NewDeletionPreparer validates immutable explicit selection without IO.
func NewDeletionPreparer(s *Service, r DeletionPlanReader, c DeletionPreparationConfig) (*DeletionPreparer, error) {
	consumers, err := deletionConsumers(c.Consumers)
	if s == nil || s.sessions == nil || nilValue(r) || err != nil || c.Version != 1 || !validOwnerTransferAudience(c.ProofAudience) || !safeID(c.ConsumerManifestVersion) {
		return nil, ErrInvalidInput
	}
	// The manifest names the organization owner and only catalog consumers;
	// which of them are installed is the composition's decision.
	if !slices.ContainsFunc(consumers, func(v DeletionConsumerContract) bool { return v.ID == "organization" }) {
		return nil, ErrInvalidInput
	}
	for _, c := range consumers {
		if !slices.Contains(OrganizationDeletionConsumers(), c.ID) {
			return nil, ErrInvalidInput
		}
	}
	c.Consumers = consumers
	return &DeletionPreparer{core: s, reader: r, config: c}, nil
}

// DeletionPrepareRequest selects exactly the retained plan and optimistic
// organization version. Proof is the original typed action-bound projection;
// the native password owner must still authenticate/consume its signed record.
type DeletionPrepareRequest struct {
	Authentication        Authentication
	CommandID             identity.CommandID
	Key                   DeletionPlanKey
	OrganizationVersion   uint64
	PlanDigest            DeletionPlanDigest
	Reason, CorrelationID string
	Proof                 auth.ReauthenticationProof
}

// DeletionPreparationInput is original borrowed custody for the eventual native
// owner. It is not a Command, execution permission, durable receipt, new lease or
// cascade admission. Native execution must recheck the original plan, holds,
// owner/last-owner policy and proofs in its original transaction.
type DeletionPreparationInput struct {
	Binding                          identity.CommandBinding
	Plan                             DeletionPlan
	Organization                     Organization
	Actor                            Member
	Session                          session.GetResult
	Authentication                   Authentication
	Proof                            auth.ReauthenticationProof
	Hold                             OrganizationHoldRecord
	Reason                           string
	ValidUntil                       time.Time
	RestoreWindow, TombstoneLifetime time.Duration
}

// DeletionPreparation is immutable read-only original intent. Zero is invalid.
// Existing Execute cannot consume it; it does not activate native deletion.
type DeletionPreparation struct{ input *DeletionPreparationInput }

// Input returns borrowed original custody, never a durable/current authority.
func (p DeletionPreparation) Input() (DeletionPreparationInput, error) {
	if p.input == nil {
		return DeletionPreparationInput{}, ErrInvalidInput
	}
	return *p.input, nil
}

// Prepare reads and authorizes only; no plan/admission/cascade mutation occurs.
func (p *DeletionPreparer) Prepare(ctx context.Context, r DeletionPrepareRequest) (out DeletionPreparation, err error) {
	defer func() {
		if recover() != nil {
			out, err = DeletionPreparation{}, ErrUnavailable
		}
	}()
	if p == nil || p.core == nil || ctx == nil || r.Key.Validate() != nil || r.OrganizationVersion == 0 || r.OrganizationVersion == ^uint64(0) || r.PlanDigest == (DeletionPlanDigest{}) || !validLifecycleReason(r.Reason) || !safeID(r.CorrelationID) {
		return out, ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return out, ErrInvalidInput
	}
	if r.Key.TenantID != r.Authentication.TenantID {
		return out, ErrForbidden
	}
	s := p.core
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if s.config.ValidateCanonicalID(bounded, r.Key.OrganizationID) != nil {
		return out, ErrInvalidInput
	}
	original, actor, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	if !p.validProof(original, r.Proof, s.config.Clock.Now()) {
		return out, ErrForbidden
	}
	query := DeletionPlanQuery{Key: r.Key, ActorID: actor}
	first, err := p.read(bounded, query, r)
	if err != nil {
		return out, err
	}
	if err := s.authorize(bounded, actor, r.Key.TenantID, r.Key.OrganizationID, first.Organization.Version, Delete, r.CorrelationID); err != nil {
		return out, err
	}
	current, currentActor, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	if actor != currentActor {
		return out, ErrForbidden
	}
	second, err := p.read(bounded, query, r)
	if err != nil {
		return out, err
	}
	if second.Organization != first.Organization || second.Actor != first.Actor || second.OwnerCount != first.OwnerCount || second.Plan.Digest() != first.Plan.Digest() || second.Hold != first.Hold {
		return out, ErrConflict
	}
	now := s.config.Clock.Now()
	if err := bounded.Err(); err != nil {
		return out, err
	}
	if !p.validProof(original, r.Proof, now) || !p.validProof(current, r.Proof, now) {
		return out, ErrForbidden
	}
	deadline := original.ValidUntil()
	for _, candidate := range []time.Time{current.ValidUntil(), r.Proof.Proof.ExpiresAt, r.Proof.Proof.IssuedAt.Add(15 * time.Minute)} {
		if candidate.Before(deadline) {
			deadline = candidate
		}
	}
	if !now.Before(deadline) {
		return out, ErrForbidden
	}
	op := Delete.Descriptor()
	binding := identity.CommandBinding{
		CommandID: r.CommandID, TenantID: r.Key.TenantID, UserID: actor,
		ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser,
		RecordID: string(r.Key.OrganizationID), OperationID: op.OperationID,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion, CorrelationID: r.CorrelationID,
	}
	if binding.ValidateFor(op) != nil {
		return out, ErrInvalidInput
	}
	return DeletionPreparation{input: &DeletionPreparationInput{
		Binding: binding, Plan: first.Plan, Organization: first.Organization, Actor: first.Actor,
		Session: original, Authentication: r.Authentication, Proof: r.Proof, Hold: first.Hold, Reason: r.Reason,
		ValidUntil: deadline, RestoreWindow: DeletionRestoreWindow, TombstoneLifetime: DeletionTombstoneLifetime,
	}}, nil
}

func (p *DeletionPreparer) read(ctx context.Context, q DeletionPlanQuery, r DeletionPrepareRequest) (DeletionPlanObservation, error) {
	v, err := p.reader.ReadDeletionPlan(ctx, q)
	if err != nil {
		return DeletionPlanObservation{}, publicError(ctx, err)
	}
	spec, err := v.Plan.Spec()
	if err != nil {
		return DeletionPlanObservation{}, ErrUnavailable
	}
	if spec.Key.TenantID != q.Key.TenantID || spec.Key.OrganizationID != q.Key.OrganizationID {
		return DeletionPlanObservation{}, ErrForbidden
	}
	view := View{Organization: v.Organization, Actor: v.Actor, OwnerCount: v.OwnerCount, LifecycleState: v.State}
	if !validLifecycleOwner(view, Query{TenantID: q.Key.TenantID, OrganizationID: q.Key.OrganizationID, ActorID: q.ActorID}) || v.State != LifecycleArchived {
		return DeletionPlanObservation{}, ErrForbidden
	}
	if v.Hold.Validate() != nil || v.Hold.TenantID != q.Key.TenantID || v.Hold.OrganizationID != q.Key.OrganizationID || v.Hold.OrganizationVersion != v.Organization.Version {
		return DeletionPlanObservation{}, ErrUnavailable
	}
	// A placed or uninitialized hold is not refused here: the native owner
	// reads the hold again under the organization row lock and journals the
	// refusal as an audited terminal outcome (held, or ErrHoldUninitialized).
	sameOriginalPlan := spec.Key == r.Key && v.Plan.Digest() == r.PlanDigest && spec.OrganizationVersion == r.OrganizationVersion && v.Organization.Version == spec.OrganizationVersion
	sameSelectedProfile := spec.ProfileVersion == p.config.Version && spec.ConsumerManifestVersion == p.config.ConsumerManifestVersion && slices.Equal(spec.Consumers, p.config.Consumers)
	if !sameOriginalPlan || !sameSelectedProfile {
		return DeletionPlanObservation{}, ErrConflict
	}
	if v.Cascade != nil {
		if v.Cascade.Validate() != nil {
			return DeletionPlanObservation{}, ErrUnavailable
		}
		if v.Cascade.CascadeID != r.Key.CascadeID || v.Cascade.Generation != r.Key.Generation {
			return DeletionPlanObservation{}, ErrForbidden
		}
		return DeletionPlanObservation{}, ErrConflict
	}
	if p.core.config.Clock.Now().Before(spec.ArchivedAt.Add(DeletionRestoreWindow)) {
		return DeletionPlanObservation{}, ErrConflict
	}
	return v, nil
}

func (p *DeletionPreparer) validProof(observed session.GetResult, proof auth.ReauthenticationProof, now time.Time) bool {
	if observed.ValidateAt(now) != nil {
		return false
	}
	lifetime, err := observed.Session.Lifetime(now)
	if err != nil || !lifetime.Fresh {
		return false
	}
	b, err := observed.Session.Bindings()
	return err == nil && proof.Proof.Method == "password" && proof.Proof.Assurance == auth.AssuranceSingleFactor && proof.Validate(auth.ReauthenticationUse{ProofUse: auth.ProofUse{Tenant: string(b.TenantID), Subject: string(b.UserID), Purpose: "identity.password.verify", Audience: p.config.ProofAudience, Now: now}, SessionID: b.SessionID, SessionVersion: b.Version, Action: string(Delete), MaximumAge: 15 * time.Minute}) == nil
}

// Format prevents credential, signed-proof and correlated intent diagnostics.
func (DeletionPreparation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.DeletionPreparation(redacted)"))
}

// MarshalJSON rejects accidental persistence/transport of borrowed custody.
func (DeletionPreparation) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// Format withholds borrowed original proof/session material.
func (DeletionPrepareRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.DeletionPrepareRequest(redacted)"))
}

// MarshalJSON rejects implicit credential-bearing request serialization.
func (DeletionPrepareRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// Format withholds signed proof and original session/bearer custody.
func (DeletionPreparationInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.DeletionPreparationInput(redacted)"))
}

// MarshalJSON rejects implicit credential-bearing input serialization.
func (DeletionPreparationInput) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText rejects implicit text/map-key export of original custody.
func (DeletionPreparationInput) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText rejects implicit text/map-key export of original custody.
func (DeletionPrepareRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// MarshalText rejects implicit text/map-key export of original custody.
func (DeletionPreparation) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

// Format hides borrowed authentication/policy and native reader plumbing.
func (*DeletionPreparer) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.DeletionPreparer(redacted)"))
}
