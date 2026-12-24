package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// DeletionWaiverOperationRequest waives one external consumer's unsupported
// external delete of an admitted deletion, named by its acknowledgement
// digest.
type DeletionWaiverOperationRequest struct {
	Authentication        organization.Authentication
	IdempotencyKey        identity.IdempotencyKey
	OrganizationID        organization.ID
	CascadeID             organization.CascadeID
	Generation            uint64
	ConsumerID            string
	AcknowledgementDigest [32]byte
	Purpose               string
	CorrelationID         string
}

// DeletionWaiverService is the privacy administrator's waiver owner: the
// legal-hold profile's membership-free, tenant-bound actor, authorized for
// organization.deletion-waiver. It is internal, not an HTTP transport, and
// borrows the operation coordinator and pool. A waiver is an audited command
// that advances the organization version.
type DeletionWaiverService struct {
	operations *operationServiceState
	preparer   *organization.DeletionWaiverPreparer
	config     organization.OrganizationHoldConfig
}

// NewDeletionWaiverService validates the privacy administrator without IO.
// Recovery of a waiver is admitted by the same administrator's waiver
// statement, in any organization state.
func NewDeletionWaiverService(source *OperationService, c organization.OrganizationHoldConfig) (*DeletionWaiverService, error) {
	if source == nil || source.state == nil {
		return nil, organization.ErrInvalidInput
	}
	state := source.state()
	if state == nil || state.source == nil || state.source.participant == nil || state.source.participant.config.Lifecycle.Version != 1 {
		return nil, organization.ErrInvalidInput
	}
	preparer, err := organization.NewDeletionWaiverPreparer(state.source.core, state.source.participant.repository, c)
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	return &DeletionWaiverService{operations: state, preparer: preparer, config: c}, nil
}

// Waive records the waiver once per request key. Only an external consumer
// whose latest acknowledgement is exactly the named unsupported external
// delete of an unclosed deletion is eligible; the database repeats the
// external and unclosed checks under the organization row.
func (s *DeletionWaiverService) Waive(ctx context.Context, r DeletionWaiverOperationRequest, network string) (organization.StoreResult, error) {
	if ctx == nil || s == nil || s.operations == nil || !operationNetwork(network) || !scope(r.CorrelationID) || !organization.ValidDeletionWaiverPurpose(r.Purpose) || r.Generation == 0 || r.AcknowledgementDigest == ([32]byte{}) {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	profile := s.config.Profile
	if r.Authentication.TenantID != profile.TenantID {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	waiver := &deletionWaiverInvocation{owner: s}
	p := &operationInvocation{state: s.operations, op: organization.Update, deletionWaiver: waiver}
	p.prepareNative = func(ctx context.Context, service *Service, id identity.CommandID) (PreparedCommand, error) {
		return waiver.prepare(ctx, service, organization.DeletionWaiverRequest{Authentication: r.Authentication, CommandID: id, OrganizationID: r.OrganizationID, CascadeID: r.CascadeID, Generation: r.Generation, ConsumerID: r.ConsumerID, AcknowledgementDigest: r.AcknowledgementDigest, Purpose: r.Purpose, CorrelationID: r.CorrelationID}, network)
	}
	fields := []identity.FeatureField{text("id", string(r.OrganizationID)), text("deletion-cascade", string(r.CascadeID)), number("deletion-generation", r.Generation), text(deletionWaiverConsumerField, r.ConsumerID), text("waiver-digest", hex.EncodeToString(r.AcknowledgementDigest[:])), text(deletionWaiverPurposeField, r.Purpose), text("hold-authority", profile.AuthorityID), text("hold-actor", string(profile.ActorID)), number("hold-profile", profile.Version), number("hold-policy", profile.PolicyVersion)}
	result, err := s.operations.keyedForPrincipal(ctx, r.Authentication.TenantID, r.IdempotencyKey, fields, network, p,
		// Admission reads no organization: a keyed replay of a waiver that
		// committed before closure returns its stored receipt.
		func(ctx context.Context) (identity.UserID, error) { return s.preparer.Admit(ctx, r.Authentication) },
		func(ctx context.Context, service *Service, binding identity.CommandBinding) (organization.StoreResult, error) {
			return service.Recover(ctx, r.Authentication, Recovery{Binding: binding})
		})
	return result, operationError(ctx, err)
}

// The kernel copies these waiver fields onto the success audit.
const (
	deletionWaiverConsumerField = "waiver-consumer"
	deletionWaiverPurposeField  = "waiver-purpose"
)

// Invocation-local original intent; only this private clone, prepared under
// the configured privacy administrator, can execute its exact command.
type deletionWaiverInvocation struct {
	owner   *DeletionWaiverService
	input   *organization.DeletionWaiverInput
	command identity.Command
}

func (h *deletionWaiverInvocation) prepare(ctx context.Context, service *Service, r organization.DeletionWaiverRequest, network string) (PreparedCommand, error) {
	prepared, err := h.owner.preparer.Prepare(ctx, r)
	if err != nil {
		return PreparedCommand{}, err
	}
	in, err := prepared.Input()
	if err != nil || in.Profile != h.owner.config.Profile {
		return PreparedCommand{}, organization.ErrForbidden
	}
	fields, err := sessionpg.OriginalSessionFields(in.Session.Session)
	if err != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	q, o := in.Query, in.Observation
	fields = append(fields, text("id", string(q.OrganizationID)), number("version", o.Organization.Version), text("deletion-cascade", string(q.CascadeID)), number("deletion-generation", q.Generation), text(deletionWaiverConsumerField, q.ConsumerID), text("waiver-digest", hex.EncodeToString(o.AcknowledgementDigest[:])), text(deletionWaiverPurposeField, in.Purpose), text("hold-authority", in.Profile.AuthorityID), number("hold-profile", in.Profile.Version), number("hold-policy", in.Profile.PolicyVersion), text("hold-until", in.ValidUntil.UTC().Format(time.RFC3339Nano)))
	native, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: in.Binding, Operation: organization.DeletionWaiverOperation(), Fields: fields}, in.Authentication.Bearer)
	if err != nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	var at time.Time
	if err = service.participant.repository.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return PreparedCommand{}, storageError(ctx, err)
	}
	native, counters, err := service.config.Risk.PrepareCommandCounters(native, risk.Subject{Actor: string(in.Binding.ActorID), Resource: in.Binding.RecordID, Network: network}, at.UTC())
	if err != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	h.input, h.command = &in, native
	plan, err := service.plan(native, counters, at.UTC())
	if err != nil {
		return PreparedCommand{}, err
	}
	return PreparedCommand{state: &preparedState{owner: service, native: native, plan: plan, binding: in.Binding}}, nil
}

func (p *Contributor) decodeDeletionWaiver(command identity.Command, spec identity.FeatureCommandSpec) (nativeCommand, error) {
	h := p.deletionWaiver
	if h == nil || h.owner == nil || h.input == nil || h.command != command {
		return nativeCommand{}, organization.ErrForbidden
	}
	in := h.input
	if in.Profile != h.owner.config.Profile || in.Profile.TenantID != in.Binding.TenantID || in.Profile.ActorID != in.Binding.UserID || in.Binding.ActorID != identity.ActorID(in.Profile.ActorID) || in.Binding != spec.Binding || spec.Operation != organization.DeletionWaiverOperation() || in.Binding.PolicyID != p.config.PolicyID || in.Binding.PolicyVersion != p.config.PolicyVersion || string(in.Query.OrganizationID) != in.Binding.RecordID {
		return nativeCommand{}, organization.ErrForbidden
	}
	return nativeCommand{spec: spec, operation: organization.Update, org: in.Observation.Organization, original: in.Session.Session, until: in.ValidUntil, waiver: in}, nil
}

func organizationWaiverBinding(b identity.CommandBinding) bool {
	return b.OperationID == string(organization.Update) && b.SchemaID == organization.DeletionWaiverOperation().SchemaID && b.SchemaVersion == 1
}

// mutateDeletionWaiver re-reads the consumer under the organization row lock,
// requires the prepared observation unchanged, writes the waiver and advances
// the organization version.
func (p *Contributor) mutateDeletionWaiver(ctx context.Context, w kernel.Work, c nativeCommand) error {
	in := c.waiver
	if in == nil || p.deletionWaiver == nil || in.Profile.ActorID != c.spec.Binding.UserID {
		return identity.ForbiddenError{}
	}
	_, row, err := lockOrganizationHold(ctx, w, c.spec.Binding.TenantID, c.org.ID)
	if err != nil {
		return err
	}
	if row.lifecycle != organization.LifecycleArchived || row.name != c.org.Name || row.slug != c.org.Slug {
		return identity.ConflictError{}
	}
	current, err := readDeletionWaiver(ctx, workQuerier{w}, in.Query, c.org)
	if err != nil {
		return err
	}
	current.Lifecycle = row.lifecycle
	if current != in.Observation {
		return identity.ConflictError{}
	}
	q, b := in.Query, c.spec.Binding
	if _, err = w.Exec(ctx, `INSERT INTO organization.deletion_waivers(tenant_id,organization_id,cascade_id,generation,consumer_id,acknowledgement_digest,actor_id,purpose,command_id,waived_at) VALUES($1,$2,$3,$4::numeric,$5,$6,$7,$8,$9,clock_timestamp())`,
		string(q.TenantID), string(q.OrganizationID), string(q.CascadeID), strconv.FormatUint(q.Generation, 10), q.ConsumerID, in.Observation.AcknowledgementDigest[:], string(in.Profile.ActorID), in.Purpose, string(b.CommandID)); err != nil {
		return err
	}
	n, err := w.Exec(ctx, `UPDATE organization.organizations SET version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND version=$3::numeric AND state='archived' AND version<18446744073709551615`, string(q.TenantID), string(q.OrganizationID), strconv.FormatUint(c.org.Version, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

func (p *Contributor) checkDeletionWaiver(ctx context.Context, w kernel.Work, c nativeCommand) error {
	in := c.waiver
	if in == nil || p.deletionWaiver == nil || in.Profile.ActorID != c.spec.Binding.UserID {
		return identity.ForbiddenError{}
	}
	var version string
	var waivers int
	rows, err := w.Query(ctx, `SELECT o.version::text,(SELECT count(*)::int FROM organization.deletion_waivers x WHERE x.tenant_id=o.tenant_id AND x.organization_id=o.organization_id AND x.command_id=$3)
FROM organization.organizations o WHERE o.tenant_id=$1 AND o.organization_id=$2`, string(c.spec.Binding.TenantID), string(c.org.ID), string(c.spec.Binding.CommandID))
	if err = one(rows, err, &version, &waivers); err != nil {
		return err
	}
	if version != strconv.FormatUint(c.org.Version+1, 10) || waivers != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

// ReadDeletionWaiver implements organization.DeletionWaiverReader.
func (r *Repository) ReadDeletionWaiver(ctx context.Context, q organization.DeletionWaiverQuery) (organization.DeletionWaiverObservation, error) {
	if ctx == nil || r == nil || r.pool == nil || !scope(string(q.TenantID)) || !scope(string(q.OrganizationID)) || !scope(string(q.ActorID)) || q.Generation == 0 {
		return organization.DeletionWaiverObservation{}, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var org organization.Organization
	var version, lifecycle string
	err := r.pool.Raw().QueryRow(bounded, `SELECT slug,name,version::text,state FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, string(q.TenantID), string(q.OrganizationID)).Scan(&org.Slug, &org.Name, &version, &lifecycle)
	if err != nil {
		return organization.DeletionWaiverObservation{}, storageError(bounded, err)
	}
	org.ID, org.TenantID = q.OrganizationID, q.TenantID
	org.Active = lifecycle == string(organization.LifecycleActive)
	if org.Version, err = positive(version); err != nil {
		return organization.DeletionWaiverObservation{}, err
	}
	out, err := readDeletionWaiver(bounded, poolQuerier{r.pool.Raw()}, q, org)
	if err != nil {
		return organization.DeletionWaiverObservation{}, err
	}
	out.Lifecycle = organization.LifecycleState(lifecycle)
	return out, bounded.Err()
}

// readDeletionWaiver reads the frozen consumer, its latest acknowledgement,
// whether that acknowledgement is waived, and whether the deletion is closed.
// A consumer outside the frozen manifest or without an acknowledgement is a
// conflict.
func readDeletionWaiver(ctx context.Context, q acknowledgementQuerier, query organization.DeletionWaiverQuery, org organization.Organization) (organization.DeletionWaiverObservation, error) {
	rows, err := q.query(ctx, `SELECT m.external,a.digest,a.status,coalesce(a.limitation_code,''),
 EXISTS(SELECT 1 FROM organization.deletion_waivers w WHERE w.tenant_id=m.tenant_id AND w.cascade_id=m.cascade_id AND w.generation=m.generation AND w.consumer_id=m.consumer_id AND w.acknowledgement_digest=a.digest),
 EXISTS(SELECT 1 FROM organization.deletion_closures c WHERE c.tenant_id=m.tenant_id AND c.organization_id=m.organization_id)
FROM organization.deletion_cascade_consumers m
JOIN organization.deletion_cascades d ON d.tenant_id=m.tenant_id AND d.cascade_id=m.cascade_id AND d.generation=m.generation AND d.status=5
JOIN LATERAL (SELECT digest,status,limitation_code FROM organization.deletion_acknowledgements x
 WHERE x.tenant_id=m.tenant_id AND x.organization_id=m.organization_id AND x.cascade_id=m.cascade_id AND x.generation=m.generation AND x.consumer_id=m.consumer_id
 ORDER BY x.occurred_at DESC,x.checkpoint DESC,x.acknowledged_at DESC LIMIT 1) a ON true
WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.cascade_id=$3 AND m.generation=$4::numeric AND m.consumer_id=$5`,
		string(query.TenantID), string(query.OrganizationID), string(query.CascadeID), strconv.FormatUint(query.Generation, 10), query.ConsumerID)
	if err != nil {
		return organization.DeletionWaiverObservation{}, storageError(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return organization.DeletionWaiverObservation{}, storageError(ctx, err)
		}
		return organization.DeletionWaiverObservation{}, organization.ErrConflict
	}
	out := organization.DeletionWaiverObservation{Organization: org}
	var digest []byte
	var status, limitation string
	if err = rows.Scan(&out.External, &digest, &status, &limitation, &out.Waived, &out.Closed); err != nil {
		return organization.DeletionWaiverObservation{}, storageError(ctx, err)
	}
	if len(digest) != 32 {
		return organization.DeletionWaiverObservation{}, organization.ErrUnavailable
	}
	copy(out.AcknowledgementDigest[:], digest)
	out.Status, out.Limitation = identity.LifecycleAcknowledgementStatus(status), identity.LifecycleAcknowledgementLimitationCode(limitation)
	if rows.Next() {
		return organization.DeletionWaiverObservation{}, organization.ErrUnavailable
	}
	if err = rows.Err(); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return organization.DeletionWaiverObservation{}, storageError(ctx, err)
	}
	return out, nil
}

func (DeletionWaiverService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.DeletionWaiverService(redacted)"))
}
func (DeletionWaiverService) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (DeletionWaiverService) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// privilegedRecovery rechecks a membership-free privacy administrator's
// recovery admission before disclosure.
type privilegedRecovery interface {
	check(ctx context.Context, correlation string) error
}

// deletionWaiverRecovery admits a waiver's recovery against its organization
// in any state, the tombstone included.
type deletionWaiverRecovery struct {
	owner          *DeletionWaiverService
	authentication organization.Authentication
	organization   organization.ID
	observation    organization.DeletionWaiverRecoveryObservation
}

func (r *deletionWaiverRecovery) read(ctx context.Context, correlation string) (organization.DeletionWaiverRecoveryObservation, error) {
	return r.owner.preparer.Recover(ctx, r.authentication, r.organization, correlation)
}

func (r *deletionWaiverRecovery) check(ctx context.Context, correlation string) error {
	current, err := r.read(ctx, correlation)
	if err != nil {
		return err
	}
	if current != r.observation {
		return organization.ErrForbidden
	}
	return nil
}

// ReadDeletionWaiverOrganization implements organization.DeletionWaiverRecoveryReader.
func (r *Repository) ReadDeletionWaiverOrganization(ctx context.Context, tenant identity.TenantID, org organization.ID) (organization.DeletionWaiverRecoveryObservation, error) {
	if ctx == nil || r == nil || r.pool == nil || !scope(string(tenant)) || !scope(string(org)) {
		return organization.DeletionWaiverRecoveryObservation{}, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var out organization.DeletionWaiverRecoveryObservation
	var version, state string
	if err := r.pool.Raw().QueryRow(bounded, `SELECT slug,name,version::text,state FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(org)).Scan(&out.Organization.Slug, &out.Organization.Name, &version, &state); err != nil {
		return organization.DeletionWaiverRecoveryObservation{}, storageError(bounded, err)
	}
	out.Organization.ID, out.Organization.TenantID = org, tenant
	out.Lifecycle = organization.LifecycleState(state)
	out.Organization.Active = out.Lifecycle == organization.LifecycleActive
	n, err := positive(version)
	if err != nil {
		return organization.DeletionWaiverRecoveryObservation{}, err
	}
	out.Organization.Version = n
	return out, bounded.Err()
}
