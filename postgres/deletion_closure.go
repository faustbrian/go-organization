package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// DeletionCloseAction is the authorization action a deployment grants its
// deletion reconciler service account on each organization it may close.
const DeletionCloseAction authorization.Action = authorization.Action(organization.DeletionClose)

// deletionRedactedName replaces a deleted organization's, team's or custom
// role's name. The slug and domain claims keep their unique slots for the
// tombstone lifetime.
const deletionRedactedName = "deleted"

// DeletionClosureConfig selects the deletion reconciler. ActorID is a
// deployment service account, never a user; Authorization decides
// DeletionCloseAction for it on each organization. Every cascade carries its
// own consumer manifest, frozen at admission.
type DeletionClosureConfig struct {
	ActorID       identity.ActorID
	Authorization authorization.Service
	// Audit, when set, applies the frozen audit consumer inside the closure
	// Work itself: an unheld deletion whose other consumers are settled
	// closes once Audit proves the admission's audit record is retained, and
	// the audit acknowledgement commits with the closure. A refusal aborts
	// the Work and the deletion stays pending.
	Audit DeletionAuditAcknowledger
	// ConsumerKeys holds each consumer's own evidence keys, the current one
	// and every retained one, by consumer ID. An acknowledgement is recorded
	// only when it verifies under one of its own consumer's keys, so no
	// consumer can seal another's settlement. Every consumer that
	// acknowledges, the local ones and audit included, needs its keys here,
	// and no key may belong to two consumers.
	ConsumerKeys map[string][]identity.LifecycleAcknowledgementEvidenceKey
}

// maximumConsumerKeys bounds the keys one consumer retains.
const maximumConsumerKeys = 64

// validConsumerKeys requires at least one nonzero key per named consumer, at
// most maximumConsumerKeys each, and distinct material for every key: the
// same material at any version, under two consumers or twice under one, is
// refused, because its holder could seal under either version.
func validConsumerKeys(keys map[string][]identity.LifecycleAcknowledgementEvidenceKey) bool {
	if len(keys) == 0 {
		return false
	}
	var all []identity.LifecycleAcknowledgementEvidenceKey
	for consumer, list := range keys {
		if !scope(consumer) || len(list) == 0 || len(list) > maximumConsumerKeys {
			return false
		}
		for _, key := range list {
			if key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
				return false
			}
			for _, earlier := range all {
				if key.SameMaterial(earlier) {
					return false
				}
			}
			all = append(all, key)
		}
	}
	return true
}

// holds reports whether key is one of consumer's own keys.
func (c DeletionClosureConfig) holds(consumer string, key identity.LifecycleAcknowledgementEvidenceKey) bool {
	for _, own := range c.ConsumerKeys[consumer] {
		if own == key {
			return true
		}
	}
	return false
}

// sealedByConsumer reports whether ack verifies under one of its own
// consumer's keys.
func (c DeletionClosureConfig) sealedByConsumer(ack identity.LifecycleAcknowledgementV1) bool {
	wire, err := ack.MarshalBinary()
	if err != nil {
		return false
	}
	for _, key := range c.ConsumerKeys[ack.Record().ConsumerID] {
		if _, err := identity.ParseLifecycleAcknowledgementV1(wire, key); err == nil {
			return true
		}
	}
	return false
}

// DeletionAuditInput is what the closure proved about the cascade for the
// audit consumer: the admission's lifecycle event, the audit consumer's
// frozen contract version and the admission command's kept binding.
type DeletionAuditInput struct {
	OrganizationID  organization.ID
	CascadeID       organization.CascadeID
	Generation      uint64
	EventID         string
	ContractVersion uint32
	Admission       identity.CommandBinding
}

// DeletionAuditAcknowledger proves the admission's retained audit inside the
// closure Work, run by owner for command, and returns audit's sealed
// acknowledgement, sealed with one of the "audit" ConsumerKeys; another key
// aborts the closure Work as forbidden. A retry of the same cascade
// generation must return the same acknowledgement without writing again.
type DeletionAuditAcknowledger func(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, in DeletionAuditInput) (identity.LifecycleAcknowledgementV1, error)

// DeletionClosureService records consumer acknowledgements of admitted
// deletions and terminalizes them. It owns no process or goroutine; a worker
// or Go caller runs Close, and no HTTP route reaches it.
type DeletionClosureService struct {
	operations *operationServiceState
	config     DeletionClosureConfig
}

// NewDeletionClosureService validates the reconciler without IO and keeps its
// own copy of ConsumerKeys. Missing, empty or zero keys, more than 64 keys
// for one consumer, the same key material at any version under two
// consumers or twice under one, or an Audit port without "audit" keys is
// invalid input.
func NewDeletionClosureService(source *OperationService, c DeletionClosureConfig) (*DeletionClosureService, error) {
	if source == nil || source.state == nil || !scope(string(c.ActorID)) || c.Authorization == nil || !validConsumerKeys(c.ConsumerKeys) ||
		c.Audit != nil && len(c.ConsumerKeys["audit"]) == 0 {
		return nil, organization.ErrInvalidInput
	}
	keys := make(map[string][]identity.LifecycleAcknowledgementEvidenceKey, len(c.ConsumerKeys))
	for consumer, list := range c.ConsumerKeys {
		keys[consumer] = append([]identity.LifecycleAcknowledgementEvidenceKey(nil), list...)
	}
	c.ConsumerKeys = keys
	state := source.state()
	if state == nil || state.source == nil || state.source.participant == nil || state.source.participant.config.Lifecycle.Version != 1 {
		return nil, organization.ErrInvalidInput
	}
	return &DeletionClosureService{operations: state, config: c}, nil
}

// Acknowledge records one consumer's acknowledgement in the consumer's own
// transaction, so it commits with the consumer's mutation. The cascade must be
// pending at exactly the acknowledged ID and generation, unclosed, and planned
// with this manifest; the consumer and contract version must be in it, and
// the acknowledgement must name the admission's lifecycle event (see
// AdmissionEvent). The value must verify under one of its consumer's own
// ConsumerKeys, else ErrForbidden; this includes an exact duplicate, so keep
// a retired key listed while its acknowledgements may still be replayed. A
// database guard serializes the insert with Close, so an acknowledgement
// never commits beside a closure that did not count it; it
// holds a share lock on the organization row until the consumer's
// transaction ends, so keep that transaction short. A REPEATABLE READ
// consumer that races a closure gets ErrConflict and retries in a new
// transaction. An occurred_at more than five minutes ahead of the database
// clock is invalid input. An exact duplicate is idempotent.
func (s *DeletionClosureService) Acknowledge(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, org organization.ID, ack identity.LifecycleAcknowledgementV1) error {
	if ctx == nil || s == nil || tx == nil || !scope(string(tenant)) || !scope(string(org)) || !ack.Valid() {
		return organization.ErrInvalidInput
	}
	if !s.config.sealedByConsumer(ack) {
		return organization.ErrForbidden
	}
	r := ack.Record()
	// The acknowledgement must name the admission's own lifecycle event. The
	// insert trigger serializes against Close on the organization row, so an
	// acknowledgement never commits beside a closure that did not count it.
	var event string
	var closed bool
	var contract int64
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization.deletion_closures c WHERE c.tenant_id=d.tenant_id AND c.organization_id=d.organization_id), coalesce(encode(b.canonical_sha256,'hex'),''),
 coalesce((SELECT m.contract_version FROM organization.deletion_cascade_consumers m WHERE m.tenant_id=d.tenant_id AND m.cascade_id=d.cascade_id AND m.generation=d.generation AND m.consumer_id=$5),0)
FROM organization.deletion_cascades d
LEFT JOIN public.identity_outbox_bindings b ON b.tenant_id=d.tenant_id AND b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND b.event_index=0
WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.cascade_id=$3 AND d.generation=$4::numeric AND d.status=5 FOR SHARE OF d`,
		string(tenant), string(org), string(r.CascadeID), strconv.FormatUint(r.Generation, 10), r.ConsumerID).Scan(&closed, &event, &contract)
	if errors.Is(err, pgx.ErrNoRows) {
		return organization.ErrConflict
	}
	if err != nil {
		return storageError(ctx, err)
	}
	if closed {
		return organization.ErrConflict
	}
	// The consumer and its contract version are those the cascade froze.
	if contract == 0 || contract != int64(r.ContractVersion) {
		return organization.ErrForbidden
	}
	if r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || event == "" || r.EventID != event {
		return organization.ErrForbidden
	}
	var limitation *string
	if r.LimitationCode != "" {
		code := string(r.LimitationCode)
		limitation = &code
	}
	_, err = tx.Exec(ctx, `INSERT INTO organization.deletion_acknowledgements(tenant_id,organization_id,cascade_id,generation,consumer_id,contract_version,checkpoint,event_profile,event_id,event_schema_major,event_schema_minor,mutation_version,status,limitation_code,occurred_at,evidence_key_version,digest,acknowledged_at)
VALUES($1,$2,$3,$4::numeric,$5,$6,$7::numeric,$8,$9,$10,$11,$12::numeric,$13,$14,$15,$16,$17,clock_timestamp()) ON CONFLICT DO NOTHING`,
		string(tenant), string(org), string(r.CascadeID), strconv.FormatUint(r.Generation, 10), r.ConsumerID, int64(r.ContractVersion), strconv.FormatUint(r.CheckpointVersion, 10),
		string(r.EventProfile), r.EventID, int32(r.EventSchemaMajor), int32(r.EventSchemaMinor), strconv.FormatUint(r.MutationVersion, 10), string(r.Status), limitation,
		time.UnixMicro(r.OccurredAtMicroseconds).UTC(), int64(r.EvidenceKeyVersion), r.Digest[:])
	if err != nil {
		// The insert guard refuses an acknowledgement of a closed deletion.
		var refused *pgconn.PgError
		if errors.As(err, &refused) && refused.ConstraintName == "organization_deletion_acknowledgement_closed" {
			return organization.ErrConflict
		}
		if errors.As(err, &refused) && refused.ConstraintName == "organization_deletion_acknowledgement_future" {
			return organization.ErrInvalidInput
		}
		return storageError(ctx, err)
	}
	return nil
}

// AdmissionEvent returns the lifecycle event every acknowledgement of the
// pending cascade must name: its profile and the hex canonical digest of the
// admission's outbox event. It is unavailable once the cascade is not pending:
// the admitted cascade row never changes, so a closure, deleted or
// archived-held, ends it.
func (s *DeletionClosureService) AdmissionEvent(ctx context.Context, tenant identity.TenantID, org organization.ID, cascade organization.CascadeID, generation uint64) (identity.LifecycleEventProfileV1, string, error) {
	if ctx == nil || s == nil || !scope(string(tenant)) || !scope(string(org)) || generation == 0 {
		return "", "", organization.ErrInvalidInput
	}
	var event string
	err := s.operations.source.participant.repository.pool.Raw().QueryRow(ctx, `SELECT encode(b.canonical_sha256,'hex') FROM organization.deletion_cascades d
JOIN public.identity_outbox_bindings b ON b.tenant_id=d.tenant_id AND b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND b.event_index=0
WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.cascade_id=$3 AND d.generation=$4::numeric AND d.status=5
 AND NOT EXISTS(SELECT 1 FROM organization.deletion_closures c WHERE c.tenant_id=d.tenant_id AND c.organization_id=d.organization_id)`,
		string(tenant), string(org), string(cascade), strconv.FormatUint(generation, 10)).Scan(&event)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", organization.ErrConflict
	}
	if err != nil {
		return "", "", storageError(ctx, err)
	}
	return identity.LifecycleEventKernelLifecycleSHA256V1, event, nil
}

// SettledConsumers returns the frozen-manifest consumers of the pending
// cascade whose latest acknowledgement at the frozen contract version is
// settled: applied, not-applicable, or an external consumer's unsupported
// external delete (limited, external-operation-unsupported), waived or
// awaiting a waiver. A local consumer's limited acknowledgement is never
// settled: it is re-run, since nothing can waive it. A
// reconciler re-runs only the others, so a retry adds no acknowledgement rows
// and never replaces the digest a waiver binds. It reads only.
func (s *DeletionClosureService) SettledConsumers(ctx context.Context, tenant identity.TenantID, org organization.ID, cascade organization.CascadeID, generation uint64) ([]string, error) {
	if ctx == nil || s == nil || !scope(string(tenant)) || !scope(string(org)) || generation == 0 {
		return nil, organization.ErrInvalidInput
	}
	rows, err := s.operations.source.participant.repository.pool.Raw().Query(ctx, `SELECT m.consumer_id FROM organization.deletion_cascade_consumers m
JOIN LATERAL (SELECT contract_version,status,limitation_code FROM organization.deletion_acknowledgements x
 WHERE x.tenant_id=m.tenant_id AND x.organization_id=m.organization_id AND x.cascade_id=m.cascade_id AND x.generation=m.generation AND x.consumer_id=m.consumer_id
 ORDER BY x.occurred_at DESC,x.checkpoint DESC,x.acknowledged_at DESC LIMIT 1) a ON true
WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.cascade_id=$3 AND m.generation=$4::numeric AND a.contract_version=m.contract_version
 AND (a.status IN('applied','not-applicable') OR m.external AND a.status='limited' AND a.limitation_code='external-operation-unsupported')
ORDER BY m.consumer_id`, string(tenant), string(org), string(cascade), strconv.FormatUint(generation, 10))
	if err != nil {
		return nil, storageError(ctx, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return nil, storageError(ctx, err)
		}
		out = append(out, id)
	}
	if err = rows.Err(); err != nil {
		return nil, storageError(ctx, err)
	}
	return out, nil
}

// DeletionCloseRequest selects one admitted cascade to terminalize.
type DeletionCloseRequest struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	CascadeID      organization.CascadeID
	Generation     uint64
	CorrelationID  string
}

// DeletionCloseResult is the closure outcome. Status is DeletionPending while
// a required acknowledgement is missing, pending, limited or outcome-unknown;
// then nothing was written. A terminal status carries the closing receipt, or
// for an already closed cascade the existing closure only.
type DeletionCloseResult struct {
	Status  organization.LifecycleCascadeStatus
	Receipt organization.StoreResult
}

// deletionClosureInput is the closure intent the reconciler observed. The Work
// re-reads every value under the organization row lock and refuses a change.
type deletionClosureInput struct {
	binding         identity.CommandBinding
	organization    organization.Organization
	cascade         organization.CascadeID
	generation      uint64
	hold            organization.OrganizationHoldRecord
	status          organization.LifecycleCascadeStatus
	acknowledgement [32]byte
}

type deletionClosureInvocation struct {
	owner   *DeletionClosureService
	input   *deletionClosureInput
	command identity.Command
}

// Close terminalizes the cascade when it may close. Under the organization
// row lock the Work re-reads the hold: Held or Unknown closes as
// archived-held without erasing data. Otherwise every consumer in the
// manifest must have acknowledged applied or not-applicable, and the
// organization becomes a final 'deleted' tombstone: its name is redacted, its
// memberships, team memberships and role bindings are removed and its custom
// roles deleted, while its slug and domain claims keep their slots. A stale
// generation or a changed observation cannot terminalize.
func (s *DeletionClosureService) Close(ctx context.Context, r DeletionCloseRequest) (DeletionCloseResult, error) {
	if ctx == nil || s == nil || !scope(string(r.TenantID)) || !scope(string(r.OrganizationID)) || r.Generation == 0 || !scope(r.CorrelationID) {
		return DeletionCloseResult{}, organization.ErrInvalidInput
	}
	if _, err := organization.ParseCascadeID(string(r.CascadeID)); err != nil {
		return DeletionCloseResult{}, organization.ErrInvalidInput
	}
	core := s.operations.source.config.Core
	bounded, cancel := context.WithTimeout(ctx, core.MaximumDuration)
	defer cancel()
	in, closed, err := s.observe(bounded, r)
	if err != nil || closed != 0 {
		return DeletionCloseResult{Status: closed}, err
	}
	if in == nil {
		return DeletionCloseResult{Status: organization.CascadeDeletionPending}, nil
	}
	if err = s.authorize(bounded, r.TenantID, r.OrganizationID, in.organization.Version); err != nil {
		return DeletionCloseResult{}, err
	}
	invocation := &deletionClosureInvocation{owner: s}
	service, err := s.operations.compose(&operationInvocation{state: s.operations, op: organization.Delete, deletionClosure: invocation})
	if err != nil {
		return DeletionCloseResult{}, err
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return DeletionCloseResult{}, organization.ErrUnavailable
	}
	op := organization.DeletionClose.Descriptor()
	in.binding = identity.CommandBinding{CommandID: id, TenantID: r.TenantID, ActorID: s.config.ActorID, ActorKind: authorization.SubjectServiceAccount, RecordID: string(r.OrganizationID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: core.PolicyID, PolicyVersion: core.PolicyVersion, CorrelationID: r.CorrelationID}
	fields := []identity.FeatureField{number("version", in.organization.Version), text("deletion-cascade", string(in.cascade)), number("deletion-generation", in.generation), number("hold-version", in.hold.Version), number("hold-state", uint64(in.hold.State)), text(deletionClosureField, deletionClosureName(in.status)), text("deletion-acknowledgements", hex.EncodeToString(in.acknowledgement[:]))}
	native, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: in.binding, Operation: op, Fields: fields})
	if err != nil {
		return DeletionCloseResult{}, organization.ErrInvalidInput
	}
	var at time.Time
	if err = service.participant.repository.pool.Raw().QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return DeletionCloseResult{}, storageError(bounded, err)
	}
	// A kernel record command of a service account carries no risk counter:
	// no network, session or user is its subject.
	invocation.input, invocation.command = in, native
	plan, err := service.plan(native, kernel.CommandCounterPlan{}, at.UTC())
	if err != nil {
		return DeletionCloseResult{}, err
	}
	result, err := service.execute(bounded, PreparedCommand{state: &preparedState{owner: service, native: native, plan: plan, binding: in.binding}})
	if err != nil {
		return DeletionCloseResult{Receipt: result}, operationError(bounded, err)
	}
	return DeletionCloseResult{Status: in.status, Receipt: result}, nil
}

// observe returns the closure intent, the status of an existing closure, or
// neither when a required acknowledgement is not yet complete.
func (s *DeletionClosureService) observe(ctx context.Context, r DeletionCloseRequest) (*deletionClosureInput, organization.LifecycleCascadeStatus, error) {
	pool := s.operations.source.participant.repository.pool.Raw()
	var closed int16
	err := pool.QueryRow(ctx, `SELECT status FROM organization.deletion_closures WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id=$3 AND generation=$4::numeric`,
		string(r.TenantID), string(r.OrganizationID), string(r.CascadeID), strconv.FormatUint(r.Generation, 10)).Scan(&closed)
	if err == nil {
		return nil, organization.LifecycleCascadeStatus(closed), nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, storageError(ctx, err)
	}
	var name, slug, version, holdState, holdVersion string
	err = pool.QueryRow(ctx, `SELECT o.name,o.slug,o.version::text,
 CASE WHEN o.deletion_legal_hold IS NULL AND o.deletion_legal_hold_version IS NULL THEN 'unknown'
  WHEN o.deletion_legal_hold IS TRUE AND o.deletion_legal_hold_version IS NOT NULL THEN 'held'
  WHEN o.deletion_legal_hold IS FALSE AND o.deletion_legal_hold_version IS NOT NULL THEN 'unheld' ELSE 'invalid' END,
 coalesce(o.deletion_legal_hold_version::text,'0')
FROM organization.deletion_cascades d JOIN organization.organizations o USING(tenant_id,organization_id)
JOIN organization.deletion_plans p ON p.tenant_id=d.tenant_id AND p.organization_id=d.organization_id AND p.cascade_id=d.cascade_id AND p.generation=d.generation AND p.plan_digest=d.plan_digest
WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.cascade_id=$3 AND d.generation=$4::numeric AND d.status=5 AND o.state='archived'`,
		string(r.TenantID), string(r.OrganizationID), string(r.CascadeID), strconv.FormatUint(r.Generation, 10)).Scan(&name, &slug, &version, &holdState, &holdVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, organization.ErrConflict
	}
	if err != nil {
		return nil, 0, storageError(ctx, err)
	}
	n, err := positive(version)
	if err != nil {
		return nil, 0, err
	}
	hold, err := organizationHoldRecord(r.TenantID, r.OrganizationID, n, holdState, holdVersion)
	if err != nil {
		return nil, 0, err
	}
	in := &deletionClosureInput{organization: organization.Organization{ID: r.OrganizationID, TenantID: r.TenantID, Name: name, Slug: slug, Version: n}, cascade: r.CascadeID, generation: r.Generation, hold: hold}
	digest, outcome, _, err := s.acknowledgements(ctx, poolQuerier{pool}, r)
	if err != nil {
		return nil, 0, err
	}
	in.acknowledgement = digest
	switch hold.State {
	case organization.OrganizationHoldUnheld:
		if outcome == 0 {
			return nil, 0, nil
		}
		in.status = outcome
	case organization.OrganizationHoldHeld, organization.OrganizationHoldUnknown:
		in.status = organization.CascadeArchivedHeld
	}
	return in, 0, nil
}

// acknowledgementRows is the row cursor both a pool and a Work return.
type acknowledgementRows interface {
	Next() bool
	Scan(...any) error
	Close()
	Err() error
}

// acknowledgementQuerier reads acknowledgements in or outside a Work.
type acknowledgementQuerier interface {
	query(context.Context, string, ...any) (acknowledgementRows, error)
}

type poolQuerier struct {
	pool interface {
		Query(context.Context, string, ...any) (pgx.Rows, error)
	}
}

func (q poolQuerier) query(ctx context.Context, sql string, args ...any) (acknowledgementRows, error) {
	return q.pool.Query(ctx, sql, args...)
}

// acknowledgements digests, in the cascade's frozen manifest order, every
// consumer's latest acknowledgement and any waiver of it, and reports the
// closure it permits: CascadeDeleted when every consumer applied or is not
// applicable at its exact contract version, CascadeCompletedLocalWithExternal
// Limitation when the rest are external consumers whose latest
// acknowledgement is an unsupported external delete the privacy administrator
// waived, and zero otherwise.
func (s *DeletionClosureService) acknowledgements(ctx context.Context, q acknowledgementQuerier, r DeletionCloseRequest) ([32]byte, organization.LifecycleCascadeStatus, bool, error) {
	rows, err := q.query(ctx, `SELECT m.consumer_id,m.contract_version,m.external,coalesce(a.contract_version,0),coalesce(a.status,''),coalesce(a.limitation_code,''),coalesce(a.digest,'\x'::bytea),
 EXISTS(SELECT 1 FROM organization.deletion_waivers w WHERE w.tenant_id=m.tenant_id AND w.cascade_id=m.cascade_id AND w.generation=m.generation AND w.consumer_id=m.consumer_id AND w.acknowledgement_digest=a.digest)
FROM organization.deletion_cascade_consumers m
LEFT JOIN LATERAL (SELECT contract_version,status,limitation_code,digest FROM organization.deletion_acknowledgements x
 WHERE x.tenant_id=m.tenant_id AND x.organization_id=m.organization_id AND x.cascade_id=m.cascade_id AND x.generation=m.generation AND x.consumer_id=m.consumer_id
 ORDER BY x.occurred_at DESC,x.checkpoint DESC,x.acknowledged_at DESC LIMIT 1) a ON true
WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.cascade_id=$3 AND m.generation=$4::numeric ORDER BY m.consumer_id`,
		string(r.TenantID), string(r.OrganizationID), string(r.CascadeID), strconv.FormatUint(r.Generation, 10))
	if err != nil {
		return [32]byte{}, 0, false, storageError(ctx, err)
	}
	defer rows.Close()
	// The digest input is framed in memory and hashed once.
	var framed []byte
	consumers, complete, limited, auditInWork := 0, true, false, false
	for rows.Next() {
		var id, status, limitation string
		var version, acknowledged int64
		var external, waived bool
		var digest []byte
		if err = rows.Scan(&id, &version, &external, &acknowledged, &status, &limitation, &digest, &waived); err != nil {
			return [32]byte{}, 0, false, storageError(ctx, err)
		}
		consumers++
		framed = append(append(framed, id...), 0)
		switch {
		case acknowledged == version && (status == string(identity.LifecycleAcknowledgementApplied) || status == string(identity.LifecycleAcknowledgementNotApplicable)):
			framed = append(framed, digest...)
		case acknowledged == version && external && waived && status == string(identity.LifecycleAcknowledgementLimited) && limitation == string(identity.LifecycleLimitationExternalOperationUnsupported):
			framed = append(append(framed, digest...), "\x00waived"...)
			limited = true
		case id == "audit" && s.config.Audit != nil:
			// The closure Work applies the audit consumer itself.
			framed = append(framed, "\x00in-work"...)
			auditInWork = true
		default:
			complete = false
		}
	}
	if err = rows.Err(); err != nil {
		return [32]byte{}, 0, false, storageError(ctx, err)
	}
	out := sha256.Sum256(framed)
	switch {
	case consumers == 0 || !complete:
		// A cascade without its frozen manifest never closes as deleted.
		return out, 0, false, nil
	case limited:
		return out, organization.CascadeCompletedLocalWithExternalLimitation, auditInWork, nil
	default:
		return out, organization.CascadeDeleted, auditInWork, nil
	}
}

// authorize asks the deployment policy whether its reconciler may close the
// organization.
func (s *DeletionClosureService) authorize(ctx context.Context, tenant identity.TenantID, org organization.ID, version uint64) error {
	core := s.operations.source.config.Core
	decision, err := s.config.Authorization.Decide(ctx, authorization.DecisionContext{PolicyRevision: authorization.Revision(core.PolicyVersion), Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(s.config.ActorID)}, Action: DeletionCloseAction, Resource: authorization.Resource{Type: "organization", ID: authorization.ResourceID(org), Attributes: authorization.Attributes{"organization.policy-version": authorization.StringValue(strconv.FormatUint(version, 10))}}, Environment: authorization.Environment{Time: core.Clock.Now()}}})
	if err != nil {
		return operationError(ctx, err)
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(core.PolicyVersion) {
		return organization.ErrForbidden
	}
	return nil
}

func (p *Contributor) decodeDeletionClosure(command identity.Command, spec identity.FeatureCommandSpec) (nativeCommand, error) {
	c := p.deletionClosure
	if c == nil || c.owner == nil || c.input == nil || c.command != command {
		return nativeCommand{}, organization.ErrForbidden
	}
	in := c.input
	if in.binding != spec.Binding || spec.Operation != organization.DeletionClose.Descriptor() || in.binding.ActorID != c.owner.config.ActorID || in.binding.ActorKind != authorization.SubjectServiceAccount || in.binding.PolicyID != p.config.PolicyID || in.binding.PolicyVersion != p.config.PolicyVersion || in.hold.OrganizationVersion != in.organization.Version {
		return nativeCommand{}, organization.ErrForbidden
	}
	return nativeCommand{spec: spec, operation: organization.Delete, org: in.organization, closure: in}, nil
}

// applyDeletionClosure re-reads the observation under the organization row
// lock and writes the closure. It needs no session: the reconciler's service
// account was authorized at preparation and the closure fields bind what it saw.
func (p *Contributor) applyDeletionClosure(ctx context.Context, w kernel.Work, c nativeCommand, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	in := c.closure
	b := c.spec.Binding
	record, row, err := lockOrganizationHold(ctx, w, b.TenantID, c.org.ID)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if row.lifecycle != organization.LifecycleArchived || row.name != c.org.Name || row.slug != c.org.Slug || record != in.hold {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	var pending, closures int
	rows, err := w.Query(ctx, `SELECT (SELECT count(*)::int FROM organization.deletion_cascades WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id=$3 AND generation=$4::numeric AND status=5),(SELECT count(*)::int FROM organization.deletion_closures WHERE tenant_id=$1 AND organization_id=$2)`,
		string(b.TenantID), string(c.org.ID), string(in.cascade), strconv.FormatUint(in.generation, 10))
	if err = one(rows, err, &pending, &closures); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if pending != 1 || closures != 0 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	if deletedClosure(in.status) {
		digest, outcome, auditInWork, err := p.deletionClosure.owner.acknowledgements(ctx, workQuerier{w}, DeletionCloseRequest{TenantID: b.TenantID, OrganizationID: c.org.ID, CascadeID: in.cascade, Generation: in.generation})
		if err != nil {
			return identity.FeatureReceipt{}, err
		}
		if outcome != in.status || digest != in.acknowledgement || record.State != organization.OrganizationHoldUnheld {
			return identity.FeatureReceipt{}, identity.ConflictError{}
		}
		// The audit consumer runs before any closing write, so a refused
		// receipt aborts the Work and leaves the deletion pending.
		if auditInWork {
			if err = p.applyDeletionAudit(ctx, w, c, command); err != nil {
				return identity.FeatureReceipt{}, err
			}
		}
	} else if record.State == organization.OrganizationHoldUnheld {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	if _, err = w.Exec(ctx, `INSERT INTO organization.deletion_closures(tenant_id,organization_id,cascade_id,generation,status,organization_version,hold_version,command_id,closed_at) VALUES($1,$2,$3,$4::numeric,$5,$6::numeric,$7::numeric,$8,clock_timestamp())`,
		string(b.TenantID), string(c.org.ID), string(in.cascade), strconv.FormatUint(in.generation, 10), int16(in.status), strconv.FormatUint(c.org.Version, 10), strconv.FormatUint(record.Version, 10), string(b.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	state := "archived"
	if deletedClosure(in.status) {
		state = "deleted"
	}
	n, err := w.Exec(ctx, `UPDATE organization.organizations SET version=version+1,state=$4,name=CASE WHEN $4='deleted' THEN $5 ELSE name END WHERE tenant_id=$1 AND organization_id=$2 AND version=$3::numeric AND state='archived' AND version<18446744073709551615`,
		string(b.TenantID), string(c.org.ID), strconv.FormatUint(c.org.Version, 10), state, deletionRedactedName)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	if deletedClosure(in.status) {
		for _, statement := range []string{
			`UPDATE organization.memberships SET state='removed' WHERE tenant_id=$1 AND organization_id=$2 AND state='active'`,
			`UPDATE organization.team_memberships SET state='removed' WHERE tenant_id=$1 AND organization_id=$2 AND state='active'`,
			`UPDATE organization.role_bindings SET state='removed' WHERE tenant_id=$1 AND organization_id=$2 AND state='active'`,
			`UPDATE organization.team_role_bindings SET state='removed' WHERE tenant_id=$1 AND organization_id=$2 AND state='active'`,
			`UPDATE organization.custom_roles SET state='deleted',name='` + deletionRedactedName + `' WHERE tenant_id=$1 AND organization_id=$2`,
			`UPDATE organization.teams SET name='` + deletionRedactedName + `' WHERE tenant_id=$1 AND organization_id=$2`,
		} {
			if err = execIfPresent(ctx, w, statement, string(b.TenantID), string(c.org.ID)); err != nil {
				return identity.FeatureReceipt{}, err
			}
		}
	}
	return identity.FeatureReceipt{Operation: c.spec.Operation, BeforeVersion: c.org.Version, AfterVersion: c.org.Version + 1}, nil
}

// checkDeletionClosure repeats the closure's fences before the Work commits.
func (p *Contributor) checkDeletionClosure(ctx context.Context, w kernel.Work, c nativeCommand) error {
	b := c.spec.Binding
	var state, version string
	var status int16
	rows, err := w.Query(ctx, `SELECT o.state,o.version::text,c.status FROM organization.organizations o JOIN organization.deletion_closures c USING(tenant_id,organization_id) WHERE o.tenant_id=$1 AND o.organization_id=$2 AND c.command_id=$3`, string(b.TenantID), string(c.org.ID), string(b.CommandID))
	if err = one(rows, err, &state, &version, &status); err != nil {
		return err
	}
	want := "archived"
	if deletedClosure(c.closure.status) {
		want = "deleted"
	}
	if state != want || version != strconv.FormatUint(c.org.Version+1, 10) || organization.LifecycleCascadeStatus(status) != c.closure.status {
		return identity.ForbiddenError{}
	}
	return nil
}

// workQuerier adapts a Work to acknowledgementQuerier.
type workQuerier struct{ w kernel.Work }

func (q workQuerier) query(ctx context.Context, sql string, args ...any) (acknowledgementRows, error) {
	return q.w.Query(ctx, sql, args...)
}

func (DeletionClosureService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.DeletionClosureService(redacted)"))
}
func (DeletionClosureService) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (DeletionClosureConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.DeletionClosureConfig(redacted)"))
}
func (DeletionClosureConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// execIfPresent runs statement only when its optional table is installed: the
// team and custom-role schemas are independent selections.
func execIfPresent(ctx context.Context, w kernel.Work, statement string, tenant, org string) error {
	table := ""
	for _, name := range []string{"memberships", "team_memberships", "team_role_bindings", "role_bindings", "custom_roles", "teams"} {
		if strings.Contains(statement, "organization."+name+" ") {
			table = name
			break
		}
	}
	var present bool
	rows, err := w.Query(ctx, `SELECT to_regclass($1) IS NOT NULL`, "organization."+table)
	if err = one(rows, err, &present); err != nil {
		return err
	}
	if !present {
		return nil
	}
	_, err = w.Exec(ctx, statement, tenant, org)
	return err
}

// AcknowledgeOrganization records the organization owner's own consumer:
// the deletion admission already denied every local membership, team and
// role authority, at the organization version it moved to. Erasure of that
// data happens at closure. It acknowledges the admission's lifecycle event,
// sealed with key, in its own transaction. key must be one of the
// "organization" ConsumerKeys, else ErrForbidden before any work.
func (s *DeletionClosureService) AcknowledgeOrganization(ctx context.Context, tenant identity.TenantID, org organization.ID, cascade organization.CascadeID, generation uint64, key identity.LifecycleAcknowledgementEvidenceKey) error {
	if ctx == nil || s == nil || !scope(string(tenant)) || !scope(string(org)) || generation == 0 {
		return organization.ErrInvalidInput
	}
	if !s.config.holds("organization", key) {
		return organization.ErrForbidden
	}
	core := s.operations.source.config.Core
	bounded, cancel := context.WithTimeout(ctx, core.MaximumDuration)
	defer cancel()
	var refused error
	err := pgx.BeginFunc(bounded, s.operations.source.participant.repository.pool.Raw(), func(tx pgx.Tx) error {
		refused = s.acknowledgeOrganization(bounded, tx, tenant, org, cascade, generation, key, core.Clock.Now())
		return refused
	})
	if refused != nil {
		return refused
	}
	if err != nil {
		return storageError(bounded, err)
	}
	return nil
}

// AcknowledgeAuthorization applies the authorization consumer: it removes up
// to limit (1..1000) live grants of the deleted organization per call (role
// and team role bindings, custom roles, provider role grants, directory
// membership and directory team role grants) and acknowledges applied once
// none remain. Archive already denies their authority; removal makes the
// denial explicit before closure. While the organization's legal hold is
// held or unknown it only revokes, keeping every record: provider role grants
// keep their roles, directory team role grants are not deleted, and nothing
// is acknowledged, as a held deletion closes archived-held without it. It
// reports whether grants may remain, in which case the caller calls again.
// key must be one of the "authorization" ConsumerKeys, else ErrForbidden
// before any grant is removed.
func (s *DeletionClosureService) AcknowledgeAuthorization(ctx context.Context, tenant identity.TenantID, org organization.ID, cascade organization.CascadeID, generation uint64, key identity.LifecycleAcknowledgementEvidenceKey, limit int) (remaining bool, err error) {
	if ctx == nil || s == nil || !scope(string(tenant)) || !scope(string(org)) || generation == 0 || limit < 1 || limit > 1000 {
		return false, organization.ErrInvalidInput
	}
	if !s.config.holds("authorization", key) {
		return false, organization.ErrForbidden
	}
	core := s.operations.source.config.Core
	bounded, cancel := context.WithTimeout(ctx, core.MaximumDuration)
	defer cancel()
	var refused error
	err = pgx.BeginFunc(bounded, s.operations.source.participant.repository.pool.Raw(), func(tx pgx.Tx) error {
		remaining, refused = s.acknowledgeLocal(bounded, tx, "authorization", tenant, org, cascade, generation, key, core.Clock.Now(), func() (bool, bool, error) {
			return removeDeletedGrants(bounded, tx, tenant, org, limit)
		})
		return refused
	})
	if refused != nil {
		return false, refused
	}
	if err != nil {
		return false, storageError(bounded, err)
	}
	return remaining, nil
}

// deletedGrantRemovals lists, in dependency order, how the authorization
// consumer removes each kind of grant of an archived organization: role and
// team role bindings and custom roles change state, provider role grants lose
// their roles, directory membership grants deactivate, and directory team
// role grants are deleted as their native revocation deletes them. Each entry
// is a table name and the statement over the ctids its batch selected.
var deletedGrantRemovals = []struct {
	table, live, remove string
	// erases marks a removal that destroys the grant's record, which a
	// legal hold forbids.
	erases bool
}{
	{"role_bindings", `state='active'`, `UPDATE organization.role_bindings SET state='removed'`, false},
	{"team_role_bindings", `state='active'`, `UPDATE organization.team_role_bindings SET state='removed'`, false},
	{"custom_roles", `state='active'`, `UPDATE organization.custom_roles SET state='deleted'`, false},
	// A grant of a deleted provider is retired by the sso consumer and kept
	// as immutable history; it confers nothing and is left to that owner.
	{"provider_role_grants", `cardinality(role_ids)>0 AND NOT EXISTS(SELECT 1 FROM organization.provider_role_sources s WHERE s.tenant_id=g.tenant_id AND s.organization_id=g.organization_id AND s.provider_id=g.provider_id AND s.deletion_cascade_id IS NOT NULL)`, `UPDATE organization.provider_role_grants SET role_ids='{}'`, true},
	{"directory_membership_grants", `active`, `UPDATE organization.directory_membership_grants SET active=false,version=version+1`, false},
	{"directory_team_role_grants", `true`, `DELETE FROM organization.directory_team_role_grants`, true},
}

// removeDeletedGrants removes at most limit live grants of an archived
// organization. It reports whether any may remain and whether the consumer
// may seal: only an unheld organization with no live grant left. The hold is
// read under a share lock on the organization row, which serializes it with
// a concurrent hold change. A table whose module is not installed holds none.
func removeDeletedGrants(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, org organization.ID, limit int) (remaining, seal bool, err error) {
	var unheld bool
	err = tx.QueryRow(ctx, `SELECT deletion_legal_hold IS FALSE AND deletion_legal_hold_version IS NOT NULL FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='archived' FOR SHARE`, string(tenant), string(org)).Scan(&unheld)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, organization.ErrConflict
	}
	if err != nil {
		return false, false, storageError(ctx, err)
	}
	budget := limit
	var installed []string
	for _, removal := range deletedGrantRemovals {
		var present, retirement bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('organization.'||$1) IS NOT NULL,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid=to_regclass('organization.provider_role_sources') AND attname='deletion_cascade_id' AND NOT attisdropped)`, removal.table).Scan(&present, &retirement); err != nil {
			return false, false, storageError(ctx, err)
		}
		if !present || removal.erases && !unheld {
			continue
		}
		live := removal.live
		if removal.table == "provider_role_grants" && !retirement {
			live = `cardinality(role_ids)>0`
		}
		installed = append(installed, `EXISTS(SELECT 1 FROM organization.`+removal.table+` g WHERE g.tenant_id=$1 AND g.organization_id=$2 AND `+live+`)`)
		// #nosec G202 -- every fragment is a constant from deletedGrantRemovals.
		tag, err := tx.Exec(ctx, removal.remove+` WHERE ctid IN (SELECT g.ctid FROM organization.`+removal.table+` g WHERE g.tenant_id=$1 AND g.organization_id=$2 AND `+live+` LIMIT $3 FOR UPDATE)`, string(tenant), string(org), budget)
		if err != nil {
			return false, false, storageError(ctx, err)
		}
		budget -= int(tag.RowsAffected())
		if budget <= 0 {
			return true, false, nil
		}
	}
	if !unheld {
		return false, false, nil
	}
	// A row updated concurrently between a batch's selection and its write
	// moves and escapes the batch, so emptiness is checked, not inferred.
	if len(installed) > 0 {
		var left bool
		// #nosec G202 -- every fragment is a constant from deletedGrantRemovals.
		if err := tx.QueryRow(ctx, `SELECT `+strings.Join(installed, ` OR `), string(tenant), string(org)).Scan(&left); err != nil {
			return false, false, storageError(ctx, err)
		}
		if left {
			return true, false, nil
		}
	}
	return false, true, nil
}

// acknowledgeOrganization seals and records the organization's own
// acknowledgement inside tx.
func (s *DeletionClosureService) acknowledgeOrganization(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, org organization.ID, cascade organization.CascadeID, generation uint64, key identity.LifecycleAcknowledgementEvidenceKey, now time.Time) error {
	_, err := s.acknowledgeLocal(ctx, tx, "organization", tenant, org, cascade, generation, key, now, nil)
	return err
}

// acknowledgeLocal seals and records a consumer this owner applies itself
// inside tx. A non-nil apply runs under the consumer's manifest row lock
// first; while it reports work remaining, or declines to seal, nothing is
// acknowledged and its changes still commit.
func (s *DeletionClosureService) acknowledgeLocal(ctx context.Context, tx pgx.Tx, consumer string, tenant identity.TenantID, org organization.ID, cascade organization.CascadeID, generation uint64, key identity.LifecycleAcknowledgementEvidenceKey, now time.Time, apply func() (remaining, seal bool, err error)) (bool, error) {
	return s.acknowledgeLocalAs(ctx, tx, consumer, identity.LifecycleAcknowledgementApplied, tenant, org, cascade, generation, key, now, apply)
}

// acknowledgeLocalAs is acknowledgeLocal sealing status, applied or
// not-applicable. Either one settles the consumer once.
func (s *DeletionClosureService) acknowledgeLocalAs(ctx context.Context, tx pgx.Tx, consumer string, status identity.LifecycleAcknowledgementStatus, tenant identity.TenantID, org organization.ID, cascade organization.CascadeID, generation uint64, key identity.LifecycleAcknowledgementEvidenceKey, now time.Time, apply func() (remaining, seal bool, err error)) (bool, error) {
	// Concurrent reconcilers serialize on the frozen manifest row in a
	// statement of its own; the read below then takes a fresh snapshot that
	// sees an acknowledgement the other committed while this one waited.
	var locked int
	err := tx.QueryRow(ctx, `SELECT 1 FROM organization.deletion_cascade_consumers WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id=$3 AND generation=$4::numeric AND consumer_id=$5 FOR UPDATE`,
		string(tenant), string(org), string(cascade), strconv.FormatUint(generation, 10), consumer).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, organization.ErrConflict
	}
	if err != nil {
		return false, storageError(ctx, err)
	}
	var version, event string
	var contract int64
	var acknowledged bool
	err = tx.QueryRow(ctx, `SELECT o.version::text,encode(b.canonical_sha256,'hex'),m.contract_version,
 EXISTS(SELECT 1 FROM organization.deletion_acknowledgements a WHERE a.tenant_id=d.tenant_id AND a.organization_id=d.organization_id AND a.cascade_id=d.cascade_id AND a.generation=d.generation AND a.consumer_id=$5 AND a.status IN('applied','not-applicable') AND a.contract_version=m.contract_version)
 FROM organization.deletion_cascades d
JOIN organization.organizations o USING(tenant_id,organization_id)
JOIN public.identity_outbox_bindings b ON b.tenant_id=d.tenant_id AND b.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND b.event_index=0
JOIN organization.deletion_cascade_consumers m ON m.tenant_id=d.tenant_id AND m.cascade_id=d.cascade_id AND m.generation=d.generation AND m.consumer_id=$5
WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.cascade_id=$3 AND d.generation=$4::numeric AND d.status=5 AND o.state='archived'
 AND NOT EXISTS(SELECT 1 FROM organization.deletion_closures c WHERE c.tenant_id=d.tenant_id AND c.organization_id=d.organization_id)`,
		string(tenant), string(org), string(cascade), strconv.FormatUint(generation, 10), consumer).Scan(&version, &event, &contract, &acknowledged)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, organization.ErrConflict
	}
	// A consumer acknowledges once per cascade: a reconciler retrying while
	// other consumers finish adds no row and no new digest.
	if err == nil && acknowledged {
		return false, nil
	}
	if err != nil {
		return false, storageError(ctx, err)
	}
	n, err := positive(version)
	if err != nil {
		return false, err
	}
	if apply != nil {
		remaining, seal, err := apply()
		if err != nil || remaining || !seal {
			return remaining, err
		}
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(cascade), Generation: generation, ConsumerID: consumer, ContractVersion: uint32(contract), EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: event, EventSchemaMajor: 1, CheckpointVersion: n, MutationVersion: n, Status: status, OccurredAtMicroseconds: now.UnixMicro()}, key)
	if err != nil {
		return false, organization.ErrInvalidInput
	}
	return false, s.Acknowledge(ctx, tx, tenant, org, ack)
}

// deletionClosureField is the closure command's outcome field. The kernel
// copies it onto the success audit as organization.deletion_closure.
const deletionClosureField = "deletion-closure"

func deletionClosureName(status organization.LifecycleCascadeStatus) string {
	switch status {
	case organization.CascadeDeleted:
		return "deleted"
	case organization.CascadeCompletedLocalWithExternalLimitation:
		return "completed-local-with-external-limitation"
	case organization.CascadeArchivedHeld:
		return "archived-held"
	case organization.CascadeArchivePending, organization.CascadeArchived, organization.CascadeRestorePending, organization.CascadeActive, organization.CascadeDeletionPending, organization.CascadeUnknown:
		// No closure carries these; an empty outcome fails the command's
		// required SafeID audit field.
		return ""
	}
	return ""
}

// deletedClosure reports whether a closure status erases the organization:
// fully deleted, or deleted locally with waived external limitations.
func deletedClosure(status organization.LifecycleCascadeStatus) bool {
	return status == organization.CascadeDeleted || status == organization.CascadeCompletedLocalWithExternalLimitation
}

// applyDeletionAudit runs the configured audit consumer inside the closure
// Work and records its acknowledgement there, after checking it names this
// cascade, the audit consumer's frozen contract and the admission's event.
func (p *Contributor) applyDeletionAudit(ctx context.Context, w kernel.Work, c nativeCommand, command identity.Command) error {
	owner := p.deletionClosure.owner
	in := c.closure
	b := c.spec.Binding
	var raw []byte
	var event, admission string
	var contract int64
	rows, err := w.Query(ctx, `SELECT a.binding,d.command_id,encode(o.canonical_sha256,'hex'),m.contract_version
FROM organization.deletion_cascades d
JOIN organization.deletion_admission_bindings a ON a.tenant_id=d.tenant_id AND a.cascade_id=d.cascade_id AND a.generation=d.generation
JOIN public.identity_outbox_bindings o ON o.tenant_id=d.tenant_id AND o.command_id=decode(translate(d.command_id,'-_','+/')||'==','base64') AND o.event_index=0
JOIN organization.deletion_cascade_consumers m ON m.tenant_id=d.tenant_id AND m.cascade_id=d.cascade_id AND m.generation=d.generation AND m.consumer_id='audit'
WHERE d.tenant_id=$1 AND d.organization_id=$2 AND d.cascade_id=$3 AND d.generation=$4::numeric AND d.status=5`,
		string(b.TenantID), string(c.org.ID), string(in.cascade), strconv.FormatUint(in.generation, 10))
	if err = one(rows, err, &raw, &admission, &event, &contract); err != nil {
		// A deletion admitted without its kept binding cannot prove its audit.
		if errors.As(err, new(identity.ForbiddenError)) {
			return identity.UnavailableError{}
		}
		return err
	}
	binding, err := decodeAdmissionBinding(raw, b.TenantID, c.org.ID, identity.CommandID(admission))
	clear(raw)
	if err != nil || contract < 1 || contract > 1<<31-1 {
		return identity.UnavailableError{}
	}
	ack, err := owner.config.Audit(ctx, w, p, command, DeletionAuditInput{OrganizationID: c.org.ID, CascadeID: in.cascade, Generation: in.generation, EventID: event, ContractVersion: uint32(contract), Admission: binding})
	if err != nil {
		return err
	}
	r := ack.Record()
	if !ack.Valid() || r.ConsumerID != "audit" || r.CascadeID != identity.CascadeID(in.cascade) || r.Generation != in.generation || r.ContractVersion != uint32(contract) ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.Status != identity.LifecycleAcknowledgementApplied {
		return identity.UnavailableError{}
	}
	// The audit acknowledgement must verify under audit's own keys.
	if !owner.config.sealedByConsumer(ack) {
		return identity.ForbiddenError{}
	}
	_, err = w.Exec(ctx, `INSERT INTO organization.deletion_acknowledgements(tenant_id,organization_id,cascade_id,generation,consumer_id,contract_version,checkpoint,event_profile,event_id,event_schema_major,event_schema_minor,mutation_version,status,limitation_code,occurred_at,evidence_key_version,digest,acknowledged_at)
VALUES($1,$2,$3,$4::numeric,'audit',$5,$6::numeric,$7,$8,$9,$10,$11::numeric,$12,NULL,$13,$14,$15,clock_timestamp()) ON CONFLICT DO NOTHING`,
		string(b.TenantID), string(c.org.ID), string(in.cascade), strconv.FormatUint(in.generation, 10), int64(r.ContractVersion), strconv.FormatUint(r.CheckpointVersion, 10),
		string(r.EventProfile), r.EventID, int32(r.EventSchemaMajor), int32(r.EventSchemaMinor), strconv.FormatUint(r.MutationVersion, 10), string(r.Status),
		time.UnixMicro(r.OccurredAtMicroseconds).UTC(), int64(r.EvidenceKeyVersion), r.Digest[:])
	return err
}

// AcknowledgeAuthorizationCache applies the authorization/valkey consumer
// through projection, the repository whose provider role projection the
// deployment selected. For the projection's own organization it advances the
// projection's epoch to the deleted organization's frozen archived version
// and acknowledges applied at that version; the organization must not have
// changed since. Any other organization holds no entry in that projection,
// so the consumer is not applicable. It acknowledges once per cascade. key
// must be one of the "authorization/valkey" ConsumerKeys, else ErrForbidden
// before the projection advances.
func (s *DeletionClosureService) AcknowledgeAuthorizationCache(ctx context.Context, tenant identity.TenantID, org organization.ID, cascade organization.CascadeID, generation uint64, key identity.LifecycleAcknowledgementEvidenceKey, projection *Repository) error {
	if ctx == nil || s == nil || projection == nil || !scope(string(tenant)) || !scope(string(org)) || generation == 0 {
		return organization.ErrInvalidInput
	}
	if !s.config.holds("authorization/valkey", key) {
		return organization.ErrForbidden
	}
	version, applicable, err := projection.AdvanceProviderRoleProjectionForDeletion(ctx, tenant, org, cascade, generation)
	if err != nil {
		return err
	}
	status := identity.LifecycleAcknowledgementNotApplicable
	if applicable {
		status = identity.LifecycleAcknowledgementApplied
	}
	core := s.operations.source.config.Core
	bounded, cancel := context.WithTimeout(ctx, core.MaximumDuration)
	defer cancel()
	var refused error
	err = pgx.BeginFunc(bounded, s.operations.source.participant.repository.pool.Raw(), func(tx pgx.Tx) error {
		_, refused = s.acknowledgeLocalAs(bounded, tx, "authorization/valkey", status, tenant, org, cascade, generation, key, core.Clock.Now(), func() (bool, bool, error) {
			if !applicable {
				return false, true, nil
			}
			// The advance proved only the version it read; a change since
			// (a waiver) needs a new advance before the checkpoint holds.
			var current string
			err := tx.QueryRow(bounded, `SELECT version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='archived' FOR SHARE`, string(tenant), string(org)).Scan(&current)
			if errors.Is(err, pgx.ErrNoRows) || err == nil && current != strconv.FormatUint(version, 10) {
				return false, false, organization.ErrConflict
			}
			if err != nil {
				return false, false, storageError(bounded, err)
			}
			return false, true, nil
		})
		return refused
	})
	if refused != nil {
		return refused
	}
	if err != nil {
		return storageError(bounded, err)
	}
	return nil
}
