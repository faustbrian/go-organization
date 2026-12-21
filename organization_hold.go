package organization

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OrganizationHoldState distinguishes uninitialized legacy state from an
// authoritative unheld record. Unknown never permits deletion or erasure.
type OrganizationHoldState uint8

const (
	OrganizationHoldUnknown OrganizationHoldState = iota
	OrganizationHoldUnheld
	OrganizationHoldHeld
)

// OrganizationHoldRecord is structural primary state, not permission. Every
// accepted hold transition must advance both Version and OrganizationVersion.
type OrganizationHoldRecord struct {
	TenantID                     identity.TenantID
	OrganizationID               ID
	OrganizationVersion, Version uint64
	State                        OrganizationHoldState
}

func (r OrganizationHoldRecord) Validate() error {
	if !safeID(string(r.TenantID)) || !safeID(string(r.OrganizationID)) || r.OrganizationVersion == 0 {
		return ErrInvalidInput
	}
	if r.State == OrganizationHoldUnknown && r.Version == 0 || (r.State == OrganizationHoldUnheld || r.State == OrganizationHoldHeld) && r.Version > 0 {
		return nil
	}
	return ErrInvalidInput
}

// RequireUnheld compares exact current structural state. It grants no actor,
// store, transaction or erasure authority. Native owners must lock the original
// row and repeat this check before their original Work commits.
func (r OrganizationHoldRecord) RequireUnheld(expected OrganizationHoldRecord) error {
	if r.Validate() != nil || expected.Validate() != nil {
		return ErrInvalidInput
	}
	if r.TenantID != expected.TenantID || r.OrganizationID != expected.OrganizationID || r.State != OrganizationHoldUnheld {
		return ErrForbidden
	}
	if r != expected {
		return ErrConflict
	}
	return nil
}

type OrganizationHoldChange uint8

const (
	OrganizationHoldInitializeUnheld OrganizationHoldChange = iota + 1
	OrganizationHoldInitializeHeld
	OrganizationHoldPlace
	OrganizationHoldRelease
)

// Next defines only the closed selected transition. Initialization is explicit
// authority work, never an inferred migration/default for existing rows.
func (r OrganizationHoldRecord) Next(change OrganizationHoldChange) (OrganizationHoldRecord, error) {
	if r.Validate() != nil {
		return OrganizationHoldRecord{}, ErrInvalidInput
	}
	if r.OrganizationVersion == ^uint64(0) || r.Version == ^uint64(0) {
		return OrganizationHoldRecord{}, ErrConflict
	}
	next := r
	switch change {
	case OrganizationHoldInitializeUnheld, OrganizationHoldInitializeHeld:
		if r.State != OrganizationHoldUnknown {
			return OrganizationHoldRecord{}, ErrConflict
		}
		next.State = OrganizationHoldUnheld
		if change == OrganizationHoldInitializeHeld {
			next.State = OrganizationHoldHeld
		}
	case OrganizationHoldPlace:
		if r.State != OrganizationHoldUnheld {
			return OrganizationHoldRecord{}, ErrConflict
		}
		next.State = OrganizationHoldHeld
	case OrganizationHoldRelease:
		if r.State != OrganizationHoldHeld {
			return OrganizationHoldRecord{}, ErrConflict
		}
		next.State = OrganizationHoldUnheld
	default:
		return OrganizationHoldRecord{}, ErrInvalidInput
	}
	next.Version++
	next.OrganizationVersion++
	return next, nil
}

// OrganizationHoldOperation is an explicitly selected schema of the existing
// metadata update operation, never a new HTTP/catalog operation or ordinary
// owner/update permission to control legal holds.
func OrganizationHoldOperation() identity.FeatureOperation {
	d := Update.Descriptor()
	d.SchemaID = "organization-legal-hold"
	return d
}

// OrganizationHoldProfile is trusted composition, not request data. ActorID
// must be the configured authoritative human and current organization owner.
// PolicyVersion is the existing organization's current policy revision.
type OrganizationHoldProfile struct {
	Version       uint64
	TenantID      identity.TenantID
	ActorID       identity.UserID
	AuthorityID   string
	PolicyVersion uint64
}

type OrganizationHoldConfig struct {
	Profile OrganizationHoldProfile
	// Authorization is explicitly configured for organization.legal-hold.
	// The ordinary core organization policy never substitutes for this owner.
	Authorization authorization.Service
}

type OrganizationHoldQuery struct {
	TenantID       identity.TenantID
	OrganizationID ID
	ActorID        identity.UserID
}

type OrganizationHoldObservation struct {
	Record       OrganizationHoldRecord
	Organization Organization
	Actor        Member
	OwnerCount   uint64
	Lifecycle    LifecycleState
}

// OrganizationHoldReader is the original primary organization's bounded read
// port. Missing schema/subject must not produce an unheld observation. Actual
// legacy rows may return the explicit Unknown record for authorized enrollment.
type OrganizationHoldReader interface {
	ReadOrganizationHold(context.Context, OrganizationHoldQuery) (OrganizationHoldObservation, error)
}

type OrganizationHoldRequest struct {
	Authentication        Authentication
	CommandID             identity.CommandID
	Expected              OrganizationHoldRecord
	Change                OrganizationHoldChange
	Reason, CorrelationID string
}

type OrganizationHoldReadRequest struct {
	Authentication Authentication
	OrganizationID ID
	CorrelationID  string
}

type OrganizationHoldInput struct {
	Binding        identity.CommandBinding
	Profile        OrganizationHoldProfile
	Before, After  OrganizationHoldRecord
	Organization   Organization
	Actor          Member
	Lifecycle      LifecycleState
	Session        session.GetResult
	Authentication Authentication
	Change         OrganizationHoldChange
	Reason         string
	ValidUntil     time.Time
}

// OrganizationHoldPreparation is read-only original intent. Native execution
// must repeat same-Work current authority, row lock/CAS and final fences.
// The ordinary Command/Execute path cannot consume this distinct type.
type OrganizationHoldPreparation struct{ input *OrganizationHoldInput }

func (p OrganizationHoldPreparation) Input() (OrganizationHoldInput, error) {
	if p.input == nil {
		return OrganizationHoldInput{}, ErrInvalidInput
	}
	return *p.input, nil
}

type OrganizationHoldPreparer struct {
	core   *Service
	reader OrganizationHoldReader
	config OrganizationHoldConfig
}

func NewOrganizationHoldPreparer(s *Service, r OrganizationHoldReader, c OrganizationHoldConfig) (*OrganizationHoldPreparer, error) {
	p := c.Profile
	if s == nil || s.sessions == nil || nilValue(r) || nilValue(c.Authorization) || p.Version != 1 || !safeID(string(p.TenantID)) || !safeID(string(p.ActorID)) || !safeID(p.AuthorityID) || p.PolicyVersion == 0 || p.PolicyVersion != s.config.PolicyVersion {
		return nil, ErrInvalidInput
	}
	return &OrganizationHoldPreparer{core: s, reader: r, config: c}, nil
}

// Get discloses current hold metadata only to the same explicitly configured
// authoritative actor and legal-hold policy. Ordinary owner/read/update grants
// do not substitute. Unknown may be observed for explicit enrollment, never as
// deletion permission. This performs no mutation or original-intent renewal.
func (p *OrganizationHoldPreparer) Get(ctx context.Context, r OrganizationHoldReadRequest) (out OrganizationHoldObservation, err error) {
	defer func() {
		if recover() != nil {
			out, err = OrganizationHoldObservation{}, ErrUnavailable
		}
	}()
	if ctx == nil || p == nil || p.core == nil || !safeID(string(r.OrganizationID)) || !safeID(r.CorrelationID) {
		return out, ErrInvalidInput
	}
	profile := p.config.Profile
	if r.Authentication.TenantID != profile.TenantID {
		return out, ErrForbidden
	}
	s := p.core
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if err = s.config.ValidateCanonicalID(bounded, r.OrganizationID); err != nil {
		return out, ErrInvalidInput
	}
	original, actor, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	if actor != profile.ActorID {
		return out, ErrForbidden
	}
	q := OrganizationHoldQuery{TenantID: profile.TenantID, OrganizationID: r.OrganizationID, ActorID: actor}
	first, err := p.observe(bounded, q)
	if err != nil {
		return out, err
	}
	if err = s.authorize(bounded, actor, q.TenantID, q.OrganizationID, first.Organization.Version, Update, r.CorrelationID); err != nil {
		return out, err
	}
	policy := OrganizationHoldRequest{Expected: first.Record, CorrelationID: r.CorrelationID}
	if err = p.authorize(bounded, policy); err != nil {
		return out, err
	}
	current, currentActor, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	if currentActor != actor {
		return out, ErrForbidden
	}
	second, err := p.observe(bounded, q)
	if err != nil {
		return out, err
	}
	if first != second {
		return out, ErrConflict
	}
	if err = p.authorize(bounded, policy); err != nil {
		return out, err
	}
	if err = bounded.Err(); err != nil {
		return out, err
	}
	now := s.config.Clock.Now()
	if original.ValidateAt(now) != nil || current.ValidateAt(now) != nil {
		return out, ErrForbidden
	}
	return second, nil
}

func (p *OrganizationHoldPreparer) Prepare(ctx context.Context, r OrganizationHoldRequest) (out OrganizationHoldPreparation, err error) {
	defer func() {
		if recover() != nil {
			out, err = OrganizationHoldPreparation{}, ErrUnavailable
		}
	}()
	if ctx == nil || p == nil || p.core == nil || r.Expected.Validate() != nil || !safeID(r.CorrelationID) || !validLifecycleReason(r.Reason) {
		return out, ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(r.CommandID)); err != nil {
		return out, ErrInvalidInput
	}
	profile := p.config.Profile
	if r.Authentication.TenantID != profile.TenantID || r.Expected.TenantID != profile.TenantID {
		return out, ErrForbidden
	}
	s := p.core
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if err := s.config.ValidateCanonicalID(bounded, r.Expected.OrganizationID); err != nil {
		return out, ErrInvalidInput
	}
	original, actor, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	if actor != profile.ActorID {
		return out, ErrForbidden
	}
	q := OrganizationHoldQuery{TenantID: profile.TenantID, OrganizationID: r.Expected.OrganizationID, ActorID: actor}
	first, err := p.read(bounded, q, r.Expected)
	if err != nil {
		return out, err
	}
	after, err := first.Record.Next(r.Change)
	if err != nil {
		return out, err
	}
	if err = s.authorize(bounded, actor, q.TenantID, q.OrganizationID, first.Organization.Version, Update, r.CorrelationID); err != nil {
		return out, err
	}
	if err = p.authorize(bounded, r); err != nil {
		return out, err
	}
	current, currentActor, err := s.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	if currentActor != actor {
		return out, ErrForbidden
	}
	second, err := p.read(bounded, q, r.Expected)
	if err != nil {
		return out, err
	}
	if second != first {
		return out, ErrConflict
	}
	if err = p.authorize(bounded, r); err != nil {
		return out, err
	}
	now := s.config.Clock.Now()
	if err = bounded.Err(); err != nil {
		return out, err
	}
	if original.ValidateAt(now) != nil || current.ValidateAt(now) != nil {
		return out, ErrForbidden
	}
	until := now.Add(20 * time.Second)
	for _, candidate := range []time.Time{original.ValidUntil(), current.ValidUntil()} {
		if candidate.Before(until) {
			until = candidate
		}
	}
	op := OrganizationHoldOperation()
	binding := identity.CommandBinding{CommandID: r.CommandID, TenantID: q.TenantID, UserID: actor, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, RecordID: string(q.OrganizationID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: s.config.PolicyID, PolicyVersion: s.config.PolicyVersion, CorrelationID: r.CorrelationID}
	if binding.ValidateFor(op) != nil {
		return out, ErrInvalidInput
	}
	return OrganizationHoldPreparation{input: &OrganizationHoldInput{Binding: binding, Profile: profile, Before: first.Record, After: after, Organization: first.Organization, Actor: first.Actor, Lifecycle: first.Lifecycle, Session: original, Authentication: r.Authentication, Change: r.Change, Reason: r.Reason, ValidUntil: until}}, nil
}

func (p *OrganizationHoldPreparer) read(ctx context.Context, q OrganizationHoldQuery, expected OrganizationHoldRecord) (OrganizationHoldObservation, error) {
	v, err := p.observe(ctx, q)
	if err != nil {
		return OrganizationHoldObservation{}, err
	}
	if v.Record != expected {
		return OrganizationHoldObservation{}, ErrConflict
	}
	return v, nil
}

func (p *OrganizationHoldPreparer) observe(ctx context.Context, q OrganizationHoldQuery) (OrganizationHoldObservation, error) {
	v, err := p.reader.ReadOrganizationHold(ctx, q)
	if err != nil {
		return OrganizationHoldObservation{}, publicError(ctx, err)
	}
	view := View{Organization: v.Organization, Actor: v.Actor, OwnerCount: v.OwnerCount, LifecycleState: v.Lifecycle}
	if !validLifecycleOwner(view, Query{TenantID: q.TenantID, OrganizationID: q.OrganizationID, ActorID: q.ActorID}) || v.Record.TenantID != q.TenantID || v.Record.OrganizationID != q.OrganizationID {
		return OrganizationHoldObservation{}, ErrForbidden
	}
	if v.Record.Validate() != nil || v.Record.OrganizationVersion != v.Organization.Version {
		return OrganizationHoldObservation{}, ErrUnavailable
	}
	return v, nil
}

func (p *OrganizationHoldPreparer) authorize(ctx context.Context, r OrganizationHoldRequest) error {
	profile := p.config.Profile
	change := "read"
	if r.Change != 0 {
		change = strconv.FormatUint(uint64(r.Change), 10)
	}
	decision, err := p.config.Authorization.Decide(ctx, authorization.DecisionContext{PolicyRevision: authorization.Revision(profile.PolicyVersion), CorrelationID: r.CorrelationID, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(profile.ActorID)}, Tenant: authorization.TenantID(profile.TenantID), Action: authorization.Action(Update), Resource: authorization.Resource{Type: "organization.legal-hold", ID: authorization.ResourceID(r.Expected.OrganizationID), Attributes: authorization.Attributes{"organization.hold.authority": authorization.StringValue(profile.AuthorityID), "organization.hold.change": authorization.StringValue(change), "organization.hold.version": authorization.StringValue(strconv.FormatUint(r.Expected.Version, 10)), "organization.policy-version": authorization.StringValue(strconv.FormatUint(r.Expected.OrganizationVersion, 10))}}, Environment: authorization.Environment{Time: p.core.config.Clock.Now()}}})
	if err != nil {
		return publicError(ctx, err)
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(profile.PolicyVersion) {
		return ErrForbidden
	}
	return ctx.Err()
}

func (OrganizationHoldPreparation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.OrganizationHoldPreparation(redacted)"))
}
func (OrganizationHoldPreparation) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (OrganizationHoldConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.OrganizationHoldConfig(redacted)"))
}
func (OrganizationHoldConfig) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (OrganizationHoldConfig) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (OrganizationHoldPreparation) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (OrganizationHoldInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.OrganizationHoldInput(redacted)"))
}
func (OrganizationHoldInput) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (OrganizationHoldInput) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
