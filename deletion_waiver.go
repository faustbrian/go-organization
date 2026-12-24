package organization

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// DeletionWaiverOperation is an explicitly selected schema of the existing
// metadata update operation, like OrganizationHoldOperation: never a new
// HTTP/catalog operation, and never an ordinary owner/update permission to
// waive a deletion consumer.
func DeletionWaiverOperation() identity.FeatureOperation {
	d := Update.Descriptor()
	d.SchemaID = "organization-deletion-waiver"
	return d
}

// DeletionWaiverQuery selects one consumer of one admitted deletion for the
// configured privacy administrator.
type DeletionWaiverQuery struct {
	TenantID       identity.TenantID
	OrganizationID ID
	CascadeID      CascadeID
	Generation     uint64
	ConsumerID     string
	ActorID        identity.UserID
}

// DeletionWaiverObservation is the consumer's latest acknowledgement of the
// pending deletion and whether the frozen manifest marks it external. Closed
// reports any closure of the organization's deletion.
type DeletionWaiverObservation struct {
	Organization          Organization
	Lifecycle             LifecycleState
	External              bool
	AcknowledgementDigest [32]byte
	Status                identity.LifecycleAcknowledgementStatus
	Limitation            identity.LifecycleAcknowledgementLimitationCode
	Waived                bool
	Closed                bool
}

// DeletionWaiverReader is the organization owner's bounded read port. A
// missing cascade, consumer or acknowledgement is an error, never an
// eligible observation.
type DeletionWaiverReader interface {
	ReadDeletionWaiver(context.Context, DeletionWaiverQuery) (DeletionWaiverObservation, error)
}

// DeletionWaiverRequest waives exactly one acknowledgement: the external
// consumer's latest one, an unsupported external delete, named by digest.
// Purpose is a lowercase purpose code bound into the waiver and its audit.
type DeletionWaiverRequest struct {
	Authentication        Authentication
	CommandID             identity.CommandID
	OrganizationID        ID
	CascadeID             CascadeID
	Generation            uint64
	ConsumerID            string
	AcknowledgementDigest [32]byte
	Purpose               string
	CorrelationID         string
}

// DeletionWaiverInput is read-only original intent. Native execution must
// repeat same-Work current authority, the row lock and the eligibility read.
type DeletionWaiverInput struct {
	Binding        identity.CommandBinding
	Profile        OrganizationHoldProfile
	Query          DeletionWaiverQuery
	Observation    DeletionWaiverObservation
	Session        session.GetResult
	Authentication Authentication
	Purpose        string
	ValidUntil     time.Time
}

// DeletionWaiverPreparation is the distinct prepared type the ordinary
// Command/Execute path cannot consume.
type DeletionWaiverPreparation struct{ input *DeletionWaiverInput }

func (p DeletionWaiverPreparation) Input() (DeletionWaiverInput, error) {
	if p.input == nil {
		return DeletionWaiverInput{}, ErrInvalidInput
	}
	return *p.input, nil
}

// DeletionWaiverPreparer authorizes the configured membership-free,
// tenant-bound privacy administrator (the legal-hold profile) for
// organization.deletion-waiver. The ordinary organization policy never
// substitutes for it.
type DeletionWaiverPreparer struct {
	core   *Service
	reader DeletionWaiverReader
	config OrganizationHoldConfig
}

func NewDeletionWaiverPreparer(s *Service, r DeletionWaiverReader, c OrganizationHoldConfig) (*DeletionWaiverPreparer, error) {
	p := c.Profile
	if s == nil || s.sessions == nil || nilValue(r) || nilValue(c.Authorization) || p.Version != 1 || !safeID(string(p.TenantID)) || !safeID(string(p.ActorID)) || !safeID(p.AuthorityID) || p.PolicyVersion == 0 || p.PolicyVersion != s.config.PolicyVersion {
		return nil, ErrInvalidInput
	}
	return &DeletionWaiverPreparer{core: s, reader: r, config: c}, nil
}

// Prepare admits a waiver only for an external consumer whose latest
// acknowledgement of the unclosed deletion is exactly the named unsupported
// external delete, not already waived. Rejection, outage, timeout and unknown
// outcomes are never "unsupported" and are refused.
func (p *DeletionWaiverPreparer) Prepare(ctx context.Context, r DeletionWaiverRequest) (out DeletionWaiverPreparation, err error) {
	defer func() {
		if recover() != nil {
			out, err = DeletionWaiverPreparation{}, ErrUnavailable
		}
	}()
	if ctx == nil || p == nil || p.core == nil || !safeID(string(r.OrganizationID)) || r.Generation == 0 || !safeID(r.CorrelationID) || !ValidDeletionWaiverPurpose(r.Purpose) || r.AcknowledgementDigest == ([32]byte{}) || !slices.Contains(OrganizationDeletionConsumers(), r.ConsumerID) {
		return out, ErrInvalidInput
	}
	if _, err := ParseCascadeID(string(r.CascadeID)); err != nil {
		return out, ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return out, ErrInvalidInput
	}
	profile := p.config.Profile
	if r.Authentication.TenantID != profile.TenantID {
		return out, ErrForbidden
	}
	s := p.core
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if err := s.config.ValidateCanonicalID(bounded, r.OrganizationID); err != nil {
		return out, ErrInvalidInput
	}
	original, actor, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	if actor != profile.ActorID {
		return out, ErrForbidden
	}
	q := DeletionWaiverQuery{TenantID: profile.TenantID, OrganizationID: r.OrganizationID, CascadeID: r.CascadeID, Generation: r.Generation, ConsumerID: r.ConsumerID, ActorID: actor}
	first, err := p.eligible(bounded, q, r.AcknowledgementDigest)
	if err != nil {
		return out, err
	}
	if err = p.authorize(bounded, r, "waive"); err != nil {
		return out, err
	}
	current, currentActor, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	if currentActor != actor {
		return out, ErrForbidden
	}
	second, err := p.eligible(bounded, q, r.AcknowledgementDigest)
	if err != nil {
		return out, err
	}
	if second != first {
		return out, ErrConflict
	}
	if err = p.authorize(bounded, r, "waive"); err != nil {
		return out, err
	}
	if err = bounded.Err(); err != nil {
		return out, err
	}
	now := s.config.Clock.Now()
	if original.ValidateAt(now) != nil || current.ValidateAt(now) != nil {
		return out, ErrForbidden
	}
	until := now.Add(20 * time.Second)
	for _, candidate := range []time.Time{original.ValidUntil(), current.ValidUntil()} {
		if candidate.Before(until) {
			until = candidate
		}
	}
	op := DeletionWaiverOperation()
	binding := identity.CommandBinding{CommandID: r.CommandID, TenantID: q.TenantID, UserID: actor, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, RecordID: string(q.OrganizationID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion, CorrelationID: r.CorrelationID}
	if binding.ValidateFor(op) != nil {
		return out, ErrInvalidInput
	}
	return DeletionWaiverPreparation{input: &DeletionWaiverInput{Binding: binding, Profile: profile, Query: q, Observation: first, Session: original, Authentication: r.Authentication, Purpose: r.Purpose, ValidUntil: until}}, nil
}

// DeletionWaiverRecoveryObservation is the organization a waiver's
// disclosure is admitted against, in any state: a waiver committed before
// closure stays recoverable from its tombstone.
type DeletionWaiverRecoveryObservation struct {
	Organization Organization
	Lifecycle    LifecycleState
}

// DeletionWaiverRecoveryReader reads the organization for waiver recovery and
// request admission, deleted tombstones included.
type DeletionWaiverRecoveryReader interface {
	ReadDeletionWaiverOrganization(context.Context, identity.TenantID, ID) (DeletionWaiverRecoveryObservation, error)
}

// Admit authenticates the configured privacy administrator for a waiver
// request or its keyed replay. It reads no organization, so a replay of a
// waiver committed before closure reaches its stored receipt.
func (p *DeletionWaiverPreparer) Admit(ctx context.Context, a Authentication) (identity.UserID, error) {
	if ctx == nil || p == nil || p.core == nil {
		return "", ErrInvalidInput
	}
	if a.TenantID != p.config.Profile.TenantID {
		return "", ErrForbidden
	}
	bounded, cancel := context.WithTimeout(ctx, p.core.config.MaximumDuration)
	defer cancel()
	original, actor, err := p.core.authenticate(bounded, a)
	if err != nil {
		return "", err
	}
	if actor != p.config.Profile.ActorID || original.ValidateAt(p.core.config.Clock.Now()) != nil {
		return "", ErrForbidden
	}
	return actor, nil
}

// Recover admits disclosure of an earlier waiver of org to the configured
// privacy administrator with the waiver statement, in any organization state.
// It renews no authority and executes nothing.
func (p *DeletionWaiverPreparer) Recover(ctx context.Context, a Authentication, org ID, correlation string) (DeletionWaiverRecoveryObservation, error) {
	if !safeID(string(org)) || !safeID(correlation) {
		return DeletionWaiverRecoveryObservation{}, ErrInvalidInput
	}
	actor, err := p.Admit(ctx, a)
	if err != nil {
		return DeletionWaiverRecoveryObservation{}, err
	}
	reader, ok := p.reader.(DeletionWaiverRecoveryReader)
	if !ok {
		return DeletionWaiverRecoveryObservation{}, ErrUnavailable
	}
	bounded, cancel := context.WithTimeout(ctx, p.core.config.MaximumDuration)
	defer cancel()
	v, err := reader.ReadDeletionWaiverOrganization(bounded, p.config.Profile.TenantID, org)
	if err != nil {
		return DeletionWaiverRecoveryObservation{}, publicError(bounded, err)
	}
	if v.Organization.ID != org || v.Organization.TenantID != p.config.Profile.TenantID || v.Organization.Version == 0 || actor != p.config.Profile.ActorID {
		return DeletionWaiverRecoveryObservation{}, ErrForbidden
	}
	if err = p.authorize(bounded, DeletionWaiverRequest{OrganizationID: org, CorrelationID: correlation}, "recover"); err != nil {
		return DeletionWaiverRecoveryObservation{}, err
	}
	return v, nil
}

// eligible reads the consumer and refuses every state the waiver contract
// excludes: a local-authority consumer (Forbidden), and any acknowledgement
// that is not the named, unwaived unsupported external delete of an unclosed
// deletion (Conflict).
func (p *DeletionWaiverPreparer) eligible(ctx context.Context, q DeletionWaiverQuery, digest [32]byte) (DeletionWaiverObservation, error) {
	v, err := p.reader.ReadDeletionWaiver(ctx, q)
	if err != nil {
		return DeletionWaiverObservation{}, publicError(ctx, err)
	}
	o := v.Organization
	if o.ID != q.OrganizationID || o.TenantID != q.TenantID || o.Version == 0 {
		return DeletionWaiverObservation{}, ErrForbidden
	}
	// A closed deletion is the conflict the waiver contract names, whatever
	// state its organization reached.
	if v.Closed {
		return DeletionWaiverObservation{}, ErrConflict
	}
	if v.Lifecycle != LifecycleArchived || o.Active {
		return DeletionWaiverObservation{}, ErrForbidden
	}
	if !v.External || !slices.Contains(OrganizationDeletionExternalConsumers(), q.ConsumerID) {
		return DeletionWaiverObservation{}, ErrForbidden
	}
	if v.Waived || v.AcknowledgementDigest != digest || v.Status != identity.LifecycleAcknowledgementLimited || v.Limitation != identity.LifecycleLimitationExternalOperationUnsupported {
		return DeletionWaiverObservation{}, ErrConflict
	}
	return v, nil
}

// authorize decides the waiver statement for phase "waive" (a new waiver) or
// "recover" (disclosure of an earlier one), so a policy can tell them apart.
func (p *DeletionWaiverPreparer) authorize(ctx context.Context, r DeletionWaiverRequest, phase string) error {
	profile := p.config.Profile
	decision, err := p.config.Authorization.Decide(ctx, authorization.DecisionContext{PolicyRevision: authorization.Revision(profile.PolicyVersion), CorrelationID: r.CorrelationID, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(profile.ActorID)}, Tenant: authorization.TenantID(profile.TenantID), Action: authorization.Action(Update), Resource: authorization.Resource{Type: DeletionWaiverResource, ID: authorization.ResourceID(r.OrganizationID), Attributes: authorization.Attributes{
		"organization.hold.authority":         authorization.StringValue(profile.AuthorityID),
		"organization.deletion.cascade":       authorization.StringValue(string(r.CascadeID)),
		"organization.deletion.generation":    authorization.StringValue(strconv.FormatUint(r.Generation, 10)),
		"organization.deletion.consumer":      authorization.StringValue(r.ConsumerID),
		"organization.deletion.waiver-digest": authorization.StringValue(hex.EncodeToString(r.AcknowledgementDigest[:])),
		"organization.deletion.purpose":       authorization.StringValue(r.Purpose),
		"organization.deletion.waiver-phase":  authorization.StringValue(phase),
	}}, Environment: authorization.Environment{Time: p.core.config.Clock.Now()}}})
	if err != nil {
		return publicError(ctx, err)
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(profile.PolicyVersion) {
		return ErrForbidden
	}
	return ctx.Err()
}

// DeletionWaiverResource is the authorization resource type of the privacy
// administrator's waiver statement.
const DeletionWaiverResource = "organization.deletion-waiver"

// ValidDeletionWaiverPurpose reports whether purpose is a 1..64-byte lowercase
// purpose code: a letter, then letters, digits or hyphens.
func ValidDeletionWaiverPurpose(purpose string) bool {
	if len(purpose) < 1 || len(purpose) > 64 || purpose[0] < 'a' || purpose[0] > 'z' {
		return false
	}
	for _, b := range []byte(purpose) {
		if !(b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '-') {
			return false
		}
	}
	return true
}

func (DeletionWaiverPreparation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.DeletionWaiverPreparation(redacted)"))
}
func (DeletionWaiverPreparation) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (DeletionWaiverPreparation) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (DeletionWaiverInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.DeletionWaiverInput(redacted)"))
}
func (DeletionWaiverInput) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (DeletionWaiverInput) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
