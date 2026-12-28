package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// DeletionAdmissionRequest admits the deletion of one archived organization
// against a plan retained earlier with Retain. OrganizationID,
// OrganizationVersion and PlanDigest cite that plan as Retain returned it;
// admission locates it in the deletion plan index by digest, which covers the
// plan's cascade key, so the retaining request and its proof are not needed. Proof is a fresh delete-action password proof that admission
// consumes. IdempotencyKey must differ from the Retain key.
type DeletionAdmissionRequest struct {
	Authentication        organization.Authentication
	IdempotencyKey        identity.IdempotencyKey
	OrganizationID        organization.ID
	OrganizationVersion   uint64
	PlanDigest            organization.DeletionPlanDigest
	Proof                 auth.ReauthenticationProof
	Reason, CorrelationID string
}

// DeletionAdmissionResult is Admit's receipt and, for a committed admission,
// the generation-bound cascade it admitted as deletion-pending. A same-key
// replay reports the original admission, not the cascade's current status.
type DeletionAdmissionResult struct {
	organization.StoreResult
	Cascade *organization.LifecycleCascadeResult
}

// Admit atomically admits authority-denying deletion as deletion-pending: in
// one Work it locks the organization row, requires the archived organization
// at the plan's version, its current owner, an elapsed restoration window, no
// existing deletion cascade and an Unheld legal hold equal to the prepared
// one, consumes the proof, advances the organization version and writes the
// deletion cascade row with audit and outbox. The cited plan must be indexed
// for the organization at that version with that digest, and must rebuild to
// that digest under the current profile; otherwise it is a stale or unknown
// plan (ErrConflict). A placed hold is an audited terminal refusal
// (ErrForbidden); an uninitialized hold is an audited terminal refusal with
// ErrHoldUninitialized, until the privacy administrator runs
// OrganizationHoldService.Change with OrganizationHoldInitializeUnheld.
// A same-key retry returns the original receipt or refusal. The organization
// stays archived: the cascade row is the deletion-pending state, and terminal
// closure is separate.
func (s *DeletionPlanService) Admit(ctx context.Context, r DeletionAdmissionRequest, network string) (DeletionAdmissionResult, error) {
	if ctx == nil || s == nil || s.operations == nil || r.PlanDigest == (organization.DeletionPlanDigest{}) || !validLifecycleCode(r.Reason) || !scope(r.CorrelationID) || !scope(string(r.OrganizationID)) || r.OrganizationVersion == 0 || r.OrganizationVersion == ^uint64(0) {
		return DeletionAdmissionResult{}, organization.ErrInvalidInput
	}
	cited := DeletionPlanRequest{Authentication: r.Authentication, Key: organization.DeletionPlanKey{TenantID: r.Authentication.TenantID, OrganizationID: r.OrganizationID}, OrganizationVersion: r.OrganizationVersion, CorrelationID: r.CorrelationID}
	bounded, cancel := context.WithTimeout(ctx, s.operations.source.config.Core.MaximumDuration)
	// The owner and delete-policy check comes first, so the index answers
	// nothing to a caller who may not delete this organization.
	if _, _, err := s.observe(bounded, cited, &r.PlanDigest); err != nil {
		cancel()
		return DeletionAdmissionResult{}, err
	}
	plan, retained, err := s.indexedPlan(bounded, r.Authentication.TenantID, r.OrganizationID, r.OrganizationVersion, r.PlanDigest)
	cancel()
	if err != nil {
		return DeletionAdmissionResult{}, err
	}
	spec, err := plan.Spec()
	if err != nil {
		return DeletionAdmissionResult{}, organization.ErrUnavailable
	}
	source := s.operations.source
	reader := &deletionAdmissionReader{repository: source.participant.repository, plan: plan}
	preparer, err := organization.NewDeletionPreparer(source.core, reader, s.config.Profile)
	if err != nil {
		return DeletionAdmissionResult{}, organization.ErrInvalidInput
	}
	admission := &deletionAdmissionInvocation{owner: s, retained: retained}
	p := &operationInvocation{state: s.operations, op: organization.Delete, deletionAdmission: admission}
	p.prepareNative = func(ctx context.Context, service *Service, id identity.CommandID) (PreparedCommand, error) {
		return admission.prepare(ctx, service, preparer, organization.DeletionPrepareRequest{Authentication: r.Authentication, CommandID: id, Key: spec.Key, OrganizationVersion: spec.OrganizationVersion, PlanDigest: r.PlanDigest, Reason: r.Reason, CorrelationID: r.CorrelationID, Proof: r.Proof}, network)
	}
	digest := plan.Digest()
	fields := lifecycleOperationFields(organization.LifecycleOperationRequest{OrganizationID: spec.Key.OrganizationID, OrganizationVersion: spec.OrganizationVersion, Reason: r.Reason, Proof: r.Proof}, organization.LifecycleConfig{Version: s.config.Profile.Version, ProofAudience: s.config.Profile.ProofAudience})
	fields = append(fields, text("deletion-cascade", string(spec.Key.CascadeID)), number("deletion-generation", spec.Key.Generation), text("deletion-plan", hex.EncodeToString(r.PlanDigest[:])), text("deletion-retained-plan", hex.EncodeToString(digest[:])),
		// The retaining plan's actor and command enter the admission intent, so
		// the kernel can copy them onto the admission's success audit.
		text(deletionPlanActorField, string(retained.actor)), text(deletionPlanCommandField, string(retained.command)))
	result, err := s.operations.keyedForPrincipal(ctx, r.Authentication.TenantID, r.IdempotencyKey, fields, network, p,
		func(ctx context.Context) (identity.UserID, error) {
			actor, _, err := s.observe(ctx, cited, &r.PlanDigest)
			return actor, err
		},
		func(ctx context.Context, service *Service, binding identity.CommandBinding) (organization.StoreResult, error) {
			result, err := service.Recover(ctx, r.Authentication, Recovery{Binding: binding})
			// Keep the journaled hold refusal distinct before the shared
			// mapping folds it into a conflict.
			return result, holdRefusal(err)
		})
	out := DeletionAdmissionResult{StoreResult: result}
	if result.Receipt.Outcome == identity.CommitOutcomeCommitted {
		out.Cascade = &organization.LifecycleCascadeResult{CascadeID: spec.Key.CascadeID, Generation: spec.Key.Generation, Status: organization.CascadeDeletionPending}
	}
	return out, deletionAdmissionError(ctx, err)
}

// deletionAdmissionError keeps the audited hold refusals distinct.
func deletionAdmissionError(ctx context.Context, err error) error {
	return operationError(ctx, holdRefusal(err))
}

// holdRefusal maps a journaled hold refusal to its public error.
func holdRefusal(err error) error {
	var typed kernel.TypedFeatureFailureError
	if !errors.As(err, &typed) {
		return err
	}
	if typed.Code == kernel.FeatureFailureOrganizationDeletionHoldUninitialized {
		return organization.ErrHoldUninitialized
	}
	if typed.Code == kernel.FeatureFailureOrganizationDeletionHeld {
		return organization.ErrForbidden
	}
	return err
}

// deletionAdmissionInvocation is invocation-local original intent. Only the
// clone that prepared it can execute its exact opaque command; replays are
// query-only, as for the organization hold owner.
type deletionAdmissionInvocation struct {
	owner         *DeletionPlanService
	input         *organization.DeletionPreparationInput
	factorVersion uint64
	command       identity.Command
	// retained names the actor and command that retained the cited plan,
	// read from the plan index with it.
	retained retainedPlan
}

func (a *deletionAdmissionInvocation) prepare(ctx context.Context, service *Service, preparer *organization.DeletionPreparer, r organization.DeletionPrepareRequest, network string) (PreparedCommand, error) {
	prepared, err := preparer.Prepare(ctx, r)
	if err != nil {
		return PreparedCommand{}, err
	}
	in, err := prepared.Input()
	if err != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	core := service.config.Core
	// The actor's factor state selects the profile: an MFA-enrolled owner
	// proves freshness with a delete-bound step-up whose factor kind picks
	// the TOTP or OTP profile, others with a password proof.
	version, enrolled, err := mfapg.ReadPasswordSigninFactors(ctx, service.participant.repository.pool, in.Binding.TenantID, in.Binding.UserID, core.MaximumDuration)
	if err != nil {
		return PreparedCommand{}, storageError(ctx, err)
	}
	source := a.owner.config.deletionPrimary(enrolled, in.Proof.Proof.Method)
	if source == nil || version == 0 {
		return PreparedCommand{}, organization.ErrForbidden
	}
	primary, err := source.Prepare(ctx, passwordpg.ActionPrimaryRequest{TenantID: in.Binding.TenantID, CommandID: in.Binding.CommandID, RecordID: in.Binding.RecordID, Session: in.Authentication.Bearer, Proof: in.Proof, Caller: transferCaller(in.Binding, core.Clock.Now())})
	if err != nil {
		return PreparedCommand{}, storageError(ctx, err)
	}
	spec, err := in.Plan.Spec()
	if err != nil {
		return PreparedCommand{}, organization.ErrUnavailable
	}
	digest := in.Plan.Digest()
	fields := []identity.FeatureField{
		number("version", in.Organization.Version), text("slug", in.Organization.Slug), text("name", in.Organization.Name),
		number("actor-version", in.Actor.Version), text("actor-role", string(in.Actor.Role)), number("actor-authorization", in.Actor.AuthorizationVersion),
		text("deletion-cascade", string(spec.Key.CascadeID)), number("deletion-generation", spec.Key.Generation), text("deletion-plan", hex.EncodeToString(digest[:])),
		text("deletion-archived-at", spec.ArchivedAt.UTC().Format(time.RFC3339Nano)), number("hold-version", in.Hold.Version), text("deletion-reason", in.Reason),
		text("session-until", in.ValidUntil.UTC().Format(time.RFC3339Nano)),
		// The kernel copies these onto the admission's success audit.
		text(deletionPlanActorField, string(a.retained.actor)), text(deletionPlanCommandField, string(a.retained.command)),
		{Name: "action-primary.actor-factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: version}},
		{Name: "action-primary.target-factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: version}},
	}
	native, err := primary.Command(in.Binding, fields)
	if err != nil {
		return PreparedCommand{}, storageError(ctx, err)
	}
	var at time.Time
	if err = service.participant.repository.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return PreparedCommand{}, storageError(ctx, err)
	}
	native, counters, err := service.config.Risk.PrepareCommandCounters(native, risk.Subject{Actor: string(in.Binding.ActorID), Resource: in.Binding.RecordID, Network: network}, at.UTC())
	if err != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	a.input, a.factorVersion, a.command = &in, version, native
	plan, err := service.plan(native, counters, at.UTC())
	if err != nil {
		return PreparedCommand{}, err
	}
	return PreparedCommand{state: &preparedState{owner: service, native: native, plan: plan, binding: in.Binding}}, nil
}

func (p *Contributor) decodeDeletionAdmission(command identity.Command, spec identity.FeatureCommandSpec) (nativeCommand, error) {
	a := p.deletionAdmission
	if a == nil || a.owner == nil || a.input == nil || a.command != command || a.factorVersion == 0 {
		return nativeCommand{}, organization.ErrForbidden
	}
	in := a.input
	if in.Binding != spec.Binding || spec.Operation != organization.Delete.Descriptor() || in.Binding.PolicyID != p.config.PolicyID || in.Binding.PolicyVersion != p.config.PolicyVersion || in.Actor.Role != organization.RoleOwner || !in.Actor.Active || in.Hold.Validate() != nil || in.Hold.OrganizationVersion != in.Organization.Version || string(in.Binding.ActorID) != string(in.Binding.UserID) {
		return nativeCommand{}, organization.ErrForbidden
	}
	return nativeCommand{spec: spec, operation: organization.Delete, org: in.Organization, actor: in.Actor, original: in.Session.Session, until: in.ValidUntil, actorFactorVersion: a.factorVersion, targetFactorVersion: a.factorVersion, deletion: in}, nil
}

func (p *Contributor) restoreDeletion(ctx context.Context, c nativeCommand, command identity.Command) (passwordpg.ActionPrimaryAdmission, error) {
	if p.deletionAdmission == nil || p.deletionAdmission.owner == nil {
		return passwordpg.ActionPrimaryAdmission{}, identity.ForbiddenError{}
	}
	config := p.deletionAdmission.owner.config
	primary := restoredPrimary(c.original, command, config.Primary, config.TOTPPrimary, config.OTPPrimary, config.SecurityKeyPrimary)
	if primary == nil {
		return passwordpg.ActionPrimaryAdmission{}, identity.ForbiddenError{}
	}
	return primary.RestoreCommand(ctx, command, transferCaller(c.spec.Binding, c.originalTime()), session.CSRFToken{})
}

// admitDeletion runs inside the deletion Work after the shared admission. It
// reads the legal hold under the organization row lock and journals a placed
// or uninitialized hold as a typed terminal refusal.
func (p *Contributor) admitDeletion(ctx context.Context, w kernel.Work, c nativeCommand, command identity.Command) error {
	in := c.deletion
	b := c.spec.Binding
	record, row, err := lockOrganizationHold(ctx, w, b.TenantID, c.org.ID)
	if err != nil {
		return err
	}
	if row.lifecycle != organization.LifecycleArchived || row.name != c.org.Name || row.slug != c.org.Slug || record.OrganizationVersion != c.org.Version {
		return identity.ConflictError{}
	}
	switch record.State {
	case organization.OrganizationHoldUnknown:
		return w.DenyFeature(ctx, p, command, kernel.FeatureFailureOrganizationDeletionHoldUninitialized)
	case organization.OrganizationHoldHeld:
		return w.DenyFeature(ctx, p, command, kernel.FeatureFailureOrganizationDeletionHeld)
	case organization.OrganizationHoldUnheld:
	}
	if record != in.Hold {
		return identity.ConflictError{}
	}
	owner, err := readMember(ctx, w, b.TenantID, c.org.ID, identity.UserID(b.ActorID))
	if err != nil {
		return err
	}
	if owner != c.actor || !owner.Active || owner.Role != organization.RoleOwner {
		return identity.ForbiddenError{}
	}
	scope, err := OrganizationAuthorityScope(b.TenantID, c.org.ID, owner.UserID)
	if err != nil {
		return err
	}
	if err = authority.RequireAuthority(ctx, w, scope, owner.AuthorizationVersion, p.config.Session.MaximumDuration); err != nil {
		return authorityError(err)
	}
	spec, err := in.Plan.Spec()
	if err != nil {
		return identity.UnavailableError{}
	}
	var existing int
	rows, err := w.Query(ctx, `SELECT count(*)::int FROM organization.deletion_cascades WHERE tenant_id=$1 AND organization_id=$2`, string(b.TenantID), string(c.org.ID))
	if err = one(rows, err, &existing); err != nil {
		return err
	}
	if existing != 0 {
		return identity.ConflictError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	// The restoration window runs from the organization's own archive time,
	// read under the row lock, never from the plan index alone.
	var archivedAt time.Time
	rows, err = w.Query(ctx, `SELECT lifecycle_changed_at FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND state='archived'`, string(b.TenantID), string(c.org.ID))
	if err = one(rows, err, &archivedAt); err != nil {
		return err
	}
	if !archivedAt.UTC().Equal(spec.ArchivedAt) {
		return identity.ConflictError{}
	}
	if now.Before(spec.ArchivedAt.Add(in.RestoreWindow)) {
		return identity.ConflictError{}
	}
	n, err := w.Exec(ctx, `UPDATE organization.organizations SET version=version+1 WHERE tenant_id=$1 AND organization_id=$2 AND version=$3::numeric AND state='archived' AND version<18446744073709551615`, string(b.TenantID), string(c.org.ID), strconv.FormatUint(c.org.Version, 10))
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	digest := in.Plan.Digest()
	_, err = w.Exec(ctx, `INSERT INTO organization.deletion_cascades(tenant_id,organization_id,cascade_id,generation,plan_digest,organization_version,hold_version,status,command_id,admitted_at) VALUES($1,$2,$3,$4::numeric,$5,$6::numeric,$7::numeric,$8,$9,clock_timestamp())`,
		string(b.TenantID), string(c.org.ID), string(spec.Key.CascadeID), strconv.FormatUint(spec.Key.Generation, 10), digest[:], strconv.FormatUint(c.org.Version, 10), strconv.FormatUint(record.Version, 10), int16(organization.CascadeDeletionPending), string(b.CommandID))
	if err != nil {
		return err
	}
	if err = recordAdmissionBinding(ctx, w, b, c.org.ID, spec.Key.CascadeID, spec.Key.Generation); err != nil {
		return err
	}
	// The plan's manifest is frozen with the cascade: a consumer installed
	// later never joins, and none leaves.
	for _, consumer := range spec.Consumers {
		if consumer.Version > 1<<31-1 {
			return identity.InvalidInputError{Field: "deletion_manifest"}
		}
		if _, err = w.Exec(ctx, `INSERT INTO organization.deletion_cascade_consumers(tenant_id,organization_id,cascade_id,generation,consumer_id,contract_version,external) VALUES($1,$2,$3,$4::numeric,$5,$6,$7)`,
			string(b.TenantID), string(c.org.ID), string(spec.Key.CascadeID), strconv.FormatUint(spec.Key.Generation, 10), consumer.ID, int64(consumer.Version), consumer.External); err != nil {
			return err
		}
	}
	return nil
}

// checkDeletionCommit repeats the deletion fences before the Work commits.
func (p *Contributor) checkDeletionCommit(ctx context.Context, w kernel.Work, c nativeCommand) error {
	b := c.spec.Binding
	var state, version, holdState, holdVersion, command string
	rows, err := w.Query(ctx, `SELECT o.state,o.version::text,coalesce(o.deletion_legal_hold::text,'unknown'),coalesce(o.deletion_legal_hold_version::text,'0'),d.command_id
FROM organization.organizations o JOIN organization.deletion_cascades d USING(tenant_id,organization_id) WHERE o.tenant_id=$1 AND o.organization_id=$2`, string(b.TenantID), string(c.org.ID))
	if err = one(rows, err, &state, &version, &holdState, &holdVersion, &command); err != nil {
		return err
	}
	if state != string(organization.LifecycleArchived) || version != strconv.FormatUint(c.org.Version+1, 10) || holdState != "false" || holdVersion != strconv.FormatUint(c.deletion.Hold.Version, 10) || command != string(b.CommandID) {
		return identity.ForbiddenError{}
	}
	owner, err := readMember(ctx, w, b.TenantID, c.org.ID, identity.UserID(b.ActorID))
	if err != nil {
		return err
	}
	if owner != c.actor || !owner.Active || owner.Role != organization.RoleOwner {
		return identity.ForbiddenError{}
	}
	return nil
}

// deletionAdmissionReader is the native DeletionPlanReader for one admission:
// it serves the plan read from the deletion plan index under the cited key
// and digest, never one built from caller input alone, with the organization's current primary state, owner, legal
// hold and any deletion cascade.
type deletionAdmissionReader struct {
	repository *Repository
	plan       organization.DeletionPlan
}

func (r *deletionAdmissionReader) ReadDeletionPlan(ctx context.Context, q organization.DeletionPlanQuery) (organization.DeletionPlanObservation, error) {
	if ctx == nil || r == nil || r.repository == nil || r.repository.pool == nil || q.Key.Validate() != nil || !scope(string(q.ActorID)) {
		return organization.DeletionPlanObservation{}, organization.ErrInvalidInput
	}
	spec, err := r.plan.Spec()
	if err != nil || spec.Key.TenantID != q.Key.TenantID || spec.Key.OrganizationID != q.Key.OrganizationID {
		return organization.DeletionPlanObservation{}, organization.ErrForbidden
	}
	bounded, cancel := context.WithTimeout(ctx, r.repository.maximum)
	defer cancel()
	var out organization.DeletionPlanObservation
	var version, owners, actorVersion, authorizationVersion, holdState, holdVersion, cascadeGeneration string
	var cascadeID *string
	var cascadeStatus *string
	err = r.repository.pool.Raw().QueryRow(bounded, deletionAdmissionReadSQL, string(q.Key.TenantID), string(q.Key.OrganizationID), string(q.ActorID)).Scan(
		&out.Organization.Slug, &out.Organization.Name, &version, &owners, &out.State, &out.Actor.Role, &actorVersion, &authorizationVersion, &holdState, &holdVersion, &cascadeID, &cascadeGeneration, &cascadeStatus)
	if err != nil {
		return organization.DeletionPlanObservation{}, storageError(bounded, err)
	}
	out.Plan = r.plan
	out.Organization.ID, out.Organization.TenantID = q.Key.OrganizationID, q.Key.TenantID
	out.Organization.Active = out.State == organization.LifecycleActive
	out.Actor.TenantID, out.Actor.OrganizationID, out.Actor.UserID, out.Actor.Active = q.Key.TenantID, q.Key.OrganizationID, q.ActorID, true
	for _, field := range []struct {
		raw string
		dst *uint64
	}{{version, &out.Organization.Version}, {owners, &out.OwnerCount}, {actorVersion, &out.Actor.Version}, {authorizationVersion, &out.Actor.AuthorizationVersion}} {
		if *field.dst, err = positive(field.raw); err != nil {
			return organization.DeletionPlanObservation{}, err
		}
	}
	if out.Hold, err = organizationHoldRecord(q.Key.TenantID, q.Key.OrganizationID, out.Organization.Version, holdState, holdVersion); err != nil {
		return organization.DeletionPlanObservation{}, err
	}
	if cascadeID != nil {
		generation, err := positive(cascadeGeneration)
		if err != nil || cascadeStatus == nil {
			return organization.DeletionPlanObservation{}, organization.ErrUnavailable
		}
		status := cascadeStatusFromText(*cascadeStatus)
		if !status.Valid() {
			return organization.DeletionPlanObservation{}, organization.ErrUnavailable
		}
		out.Cascade = &organization.LifecycleCascadeResult{CascadeID: organization.CascadeID(*cascadeID), Generation: generation, Status: status}
	}
	return out, bounded.Err()
}

const deletionAdmissionReadSQL = `SELECT o.slug,o.name,o.version::text,o.owner_count::text,o.state,a.role,a.version::text,a.authorization_version::text,
 CASE WHEN o.deletion_legal_hold IS NULL AND o.deletion_legal_hold_version IS NULL THEN 'unknown'
  WHEN o.deletion_legal_hold IS TRUE AND o.deletion_legal_hold_version IS NOT NULL THEN 'held'
  WHEN o.deletion_legal_hold IS FALSE AND o.deletion_legal_hold_version IS NOT NULL THEN 'unheld' ELSE 'invalid' END,
 coalesce(o.deletion_legal_hold_version::text,'0'),d.cascade_id,coalesce(d.generation::text,'0'),d.status::text
FROM organization.organizations o JOIN organization.memberships a USING(tenant_id,organization_id)
LEFT JOIN organization.deletion_cascades d USING(tenant_id,organization_id)
WHERE o.tenant_id=$1 AND o.organization_id=$2 AND a.user_id=$3 AND a.state='active' AND o.state IN('active','archived')`

func (DeletionAdmissionRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.DeletionAdmissionRequest(redacted)"))
}
func (DeletionAdmissionRequest) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (DeletionAdmissionRequest) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// cascadeStatusFromText maps the stored status to its closed enum value, or
// the invalid zero value for anything else.
func cascadeStatusFromText(raw string) organization.LifecycleCascadeStatus {
	for _, status := range []organization.LifecycleCascadeStatus{organization.CascadeArchivePending, organization.CascadeArchived, organization.CascadeRestorePending, organization.CascadeActive, organization.CascadeDeletionPending, organization.CascadeArchivedHeld, organization.CascadeDeleted, organization.CascadeCompletedLocalWithExternalLimitation, organization.CascadeUnknown} {
		if strconv.FormatUint(uint64(status), 10) == raw {
			return status
		}
	}
	return 0
}
