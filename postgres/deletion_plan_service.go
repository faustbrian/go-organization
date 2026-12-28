package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"reflect"
	"slices"
	"strconv"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// DeletionPlanConfig selects code-free original plan custody only. The manifest
// records required contracts, not consumer registration or acknowledgement.
// Primary authenticates the genuine self/session/action-bound password proof;
// Retain does not consume it and does not authorize or admit deletion.
type DeletionPlanConfig struct {
	Profile organization.DeletionPreparationConfig
	Primary *passwordpg.ActionPrimarySource
	// TOTPPrimary and OTPPrimary are an MFA-enrolled owner's delete proofs: a
	// one-use, action-bound TOTP step-up (passwordpostgres
	// NewActionTOTPPrimarySource) or OTP step-up
	// (mfapostgres.NewOrganizationActionOTPFactorSource). At least one is
	// required exactly when the contributor admits password/MFA sessions
	// (ContributorConfig.MFAPassword); each must be a source of its own kind
	// and match the delete action and Profile.ProofAudience. A command uses
	// the profile of its proof's kind; a kind without a profile is refused.
	TOTPPrimary, OTPPrimary *passwordpg.ActionPrimarySource
	// SecurityKeyPrimary is a security-key enrolled owner's delete proof
	// (mfapostgres.NewOrganizationActionSecurityKeyFactorSource), bound to
	// the deleted organization. It follows TOTPPrimary and OTPPrimary's rules.
	SecurityKeyPrimary *passwordpg.ActionPrimarySource
}

// validDeletionPrimaries requires a password Primary, and with MFAPassword at
// least one factor profile, each a source of its own kind for the delete
// action and audience; without MFAPassword there is none.
func validDeletionPrimaries(mfa bool, c DeletionPlanConfig) bool {
	if c.Primary == nil || c.Primary.TOTP() || mfa != (c.TOTPPrimary != nil || c.OTPPrimary != nil || c.SecurityKeyPrimary != nil) {
		return false
	}
	for _, p := range []struct {
		source *passwordpg.ActionPrimarySource
		method string
	}{{c.TOTPPrimary, "totp"}, {c.OTPPrimary, "otp"}, {c.SecurityKeyPrimary, "security-key"}} {
		if p.source != nil && (p.source.FactorMethod() != p.method || !p.source.Matches(string(organization.Delete), c.Profile.ProofAudience)) {
			return false
		}
	}
	return true
}

// deletionPrimary selects a new delete command's proof profile: an
// MFA-enrolled owner's proof selects the factor profile of its kind, else
// the password proof.
func (c DeletionPlanConfig) deletionPrimary(enrolled bool, proofMethod string) *passwordpg.ActionPrimarySource {
	return preparedPrimary(enrolled, proofMethod, c.Primary, c.TOTPPrimary, c.OTPPrimary, c.SecurityKeyPrimary)
}

// DeletionPlanRequest selects one original scoped request and plan generation.
// Keep the exact key, intent and original proof projection for read/retry. The
// original command ID comes only from the coordinator's immutable mapping.
type DeletionPlanRequest struct {
	Authentication      organization.Authentication
	IdempotencyKey      identity.IdempotencyKey
	Key                 organization.DeletionPlanKey
	OrganizationVersion uint64
	CorrelationID       string
	Proof               auth.ReauthenticationProof
}

// DeletionPlanCustody projects authenticated acknowledged original metadata.
// It is not DeletionPreparation, executable authority or a cascade receipt.
type DeletionPlanCustody struct{ state *deletionPlanProjection }

func (c DeletionPlanCustody) Original() (identity.CommandBinding, organization.DeletionPlan, error) {
	if c.state == nil {
		return identity.CommandBinding{}, organization.DeletionPlan{}, organization.ErrInvalidInput
	}
	return c.state.Binding, c.state.Plan, nil
}

// DeletionPlanService uses the existing native request-key mapping and retained
// envelope keys, and the append-only deletion plan index from
// DeletionPlanIndexMigrationSource. It owns no journal, process or goroutine.
// Retained metadata never refreshes proof/session expiry or proves hold status.
type DeletionPlanService struct {
	operations *operationServiceState
	config     DeletionPlanConfig
}

// The root constructor validates the shared immutable profile without IO.
// No organization hold owner exists yet, so this deliberately unavailable
// reader must never turn missing hold state into native deletion admission.
type unavailableDeletionAdmission struct{}

func (unavailableDeletionAdmission) ReadDeletionPlan(context.Context, organization.DeletionPlanQuery) (organization.DeletionPlanObservation, error) {
	return organization.DeletionPlanObservation{}, organization.ErrUnavailable
}

// The constructor reads the catalog once and fails closed (ErrUnavailable)
// unless organization.deletion_plans exists with both of its guards and its
// valid unique lookup index.
func NewDeletionPlanService(ctx context.Context, source *OperationService, c DeletionPlanConfig) (*DeletionPlanService, error) {
	if ctx == nil {
		return nil, organization.ErrInvalidInput
	}
	state, err := deletionPlanConfigured(source, c)
	if err != nil {
		return nil, err
	}
	repository := state.source.participant.repository
	bounded, cancel := context.WithTimeout(ctx, repository.maximum)
	defer cancel()
	var ready bool
	if err := repository.pool.Raw().QueryRow(bounded, deletionPlanIndexReadySQL).Scan(&ready); err != nil {
		return nil, storageError(bounded, err)
	}
	if !ready {
		return nil, organization.ErrUnavailable
	}
	c.Profile.Consumers = slices.Clone(c.Profile.Consumers)
	return &DeletionPlanService{operations: state, config: c}, nil
}

// ValidateDeletionPlanConfig runs every NewDeletionPlanService check that needs
// no IO: the delete-action primary for the profile's audience, the lifecycle
// profile and the consumer manifest. A composition root calls it at startup,
// so misconfiguration fails there rather than on each request.
func ValidateDeletionPlanConfig(source *OperationService, c DeletionPlanConfig) error {
	_, err := deletionPlanConfigured(source, c)
	return err
}

func deletionPlanConfigured(source *OperationService, c DeletionPlanConfig) (*operationServiceState, error) {
	if source == nil || source.state == nil || c.Primary == nil || !c.Primary.Matches(string(organization.Delete), c.Profile.ProofAudience) {
		return nil, organization.ErrInvalidInput
	}
	state := source.state()
	if state == nil || state.source == nil || state.source.participant == nil || state.source.participant.config.Lifecycle.Version != 1 {
		return nil, organization.ErrInvalidInput
	}
	if !validDeletionPrimaries(state.source.participant.config.MFAPassword, c) {
		return nil, organization.ErrInvalidInput
	}
	if _, err := organization.NewDeletionPreparer(state.source.core, unavailableDeletionAdmission{}, c.Profile); err != nil {
		return nil, organization.ErrInvalidInput
	}
	return state, nil
}

// The index table, both guard triggers and the valid unique lookup index from
// DeletionPlanIndexMigrationSource.
const deletionPlanIndexReadySQL = `SELECT to_regclass('organization.deletion_plans') IS NOT NULL AND
 (SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid=to_regclass('organization.deletion_plans') AND NOT tgisinternal AND tgenabled<>'D'
  AND tgname IN('organization_deletion_plan_guard','organization_deletion_plan_truncate_guard'))=2 AND
 EXISTS(SELECT 1 FROM pg_catalog.pg_index WHERE indexrelid=to_regclass('organization.organization_deletion_plan_lookup')
  AND indrelid=to_regclass('organization.deletion_plans') AND indisunique AND indisvalid AND indisready AND indpred IS NULL AND indexprs IS NULL AND indnatts=4)`

// Retain acknowledges one immutable native input mapping. Its preparation
// callback performs bounded current reads and envelope encryption only. No risk
// debit, domain mutation, proof consumption, audit/outbox or deletion occurs.
// Matching retry returns the saved plan, never a new archive time/generation.
// Once the mapping is acknowledged, Retain indexes the plan for Admit.
func (s *DeletionPlanService) Retain(ctx context.Context, r DeletionPlanRequest) (DeletionPlanCustody, error) {
	got, _, err := s.original(ctx, r, retainDeletionPlan)
	return got, err
}

// ReadOriginal observes an acknowledged mapping without allocation, preparation
// callbacks or writes. Authorized absence returns found=false. Current owner,
// archived organization, read/delete policy and exact request-admission policy
// are required even when the original proof is now expired or consumed.
func (s *DeletionPlanService) ReadOriginal(ctx context.Context, r DeletionPlanRequest) (DeletionPlanCustody, bool, error) {
	return s.original(ctx, r, readDeletionPlan)
}

type deletionPlanInvocation struct {
	owner   *DeletionPlanService
	request DeletionPlanRequest
	service *Service
	intent  identity.RequestIntent
	failure error
}

type deletionPlanLookup uint8

const (
	retainDeletionPlan deletionPlanLookup = iota + 1
	readDeletionPlan
)

func (s *DeletionPlanService) original(ctx context.Context, r DeletionPlanRequest, mode deletionPlanLookup) (DeletionPlanCustody, bool, error) {
	if ctx == nil || s == nil || s.operations == nil || r.Key.Validate() != nil || r.Key.TenantID != r.Authentication.TenantID || r.OrganizationVersion == 0 || r.OrganizationVersion == ^uint64(0) || !scope(r.CorrelationID) {
		return DeletionPlanCustody{}, false, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.operations.source.config.Core.MaximumDuration)
	defer cancel()
	actor, _, err := s.observe(bounded, r, nil)
	if err != nil {
		return DeletionPlanCustody{}, false, err
	}
	// The retaining actor becomes the admission audit's deletion.plan_actor,
	// which must be an audit-safe ID; a plan is append-only, so one retained
	// by any other actor could never be admitted. Refuse it before retaining.
	if mode == retainDeletionPlan && !auditSafeActor(actor) {
		return DeletionPlanCustody{}, false, organization.ErrInvalidInput
	}
	intent, err := s.intent(r)
	if err != nil {
		return DeletionPlanCustody{}, false, err
	}
	p := &deletionPlanInvocation{owner: s, request: r, intent: intent}
	p.service, err = s.operations.compose(&operationInvocation{state: s.operations, op: organization.RetainDeletionPlan, deletionPlan: p})
	if err != nil {
		return DeletionPlanCustody{}, false, err
	}
	feature := kernel.FeatureRegistration{Contributor: p.service.participant.Descriptor(), Operation: organization.RetainDeletionPlan.Descriptor()}
	// The plan has its own operation and route scope, so one request key may
	// serve a plan and its admission without colliding.
	scope := kernel.RequestKeyScope{TenantID: r.Key.TenantID, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: string(organization.RetainDeletionPlan)}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(s.operations.config.RequestKeys.Policy.PolicyVersion), CorrelationID: r.CorrelationID, Request: authorization.Request{Tenant: authorization.TenantID(r.Key.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)}, Action: authorization.Action(organization.RetainDeletionPlan), Resource: authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(organization.RetainDeletionPlan)}}}
	var binding kernel.RequestKeyPreparationBinding
	var wire []byte
	found := true
	if mode == retainDeletionPlan {
		binding, wire, err = p.service.config.Coordinator.ResolvePreparedRequestKey(bounded, scope, r.IdempotencyKey, intent, caller, feature, p.service.participant)
	} else {
		binding, wire, found, err = p.service.config.Coordinator.ReadPreparedRequestKey(bounded, scope, r.IdempotencyKey, intent, caller, feature, p.service.participant)
	}
	defer clear(wire)
	if err != nil {
		if p.failure != nil {
			err = p.failure
		}
		return DeletionPlanCustody{}, false, operationError(bounded, err)
	}
	if !found {
		return DeletionPlanCustody{}, false, nil
	}
	projection, err := p.open(bounded, binding, wire)
	if err != nil {
		return DeletionPlanCustody{}, false, err
	}
	if _, _, err = s.observe(bounded, r, nil); err != nil {
		return DeletionPlanCustody{}, false, err
	}
	if mode == retainDeletionPlan {
		if err = s.indexPlan(bounded, projection.Binding, projection.Plan); err != nil {
			return DeletionPlanCustody{}, false, err
		}
	}
	return DeletionPlanCustody{state: &projection}, true, nil
}

// indexPlan records an acknowledged retained plan in organization.deletion_plans
// once, so admission can locate it by organization, version and digest. It
// runs only after the request-key mapping is acknowledged; a retry of Retain
// writes it if a crash came between. A different plan under the same key is a
// conflict.
func (s *DeletionPlanService) indexPlan(ctx context.Context, b identity.CommandBinding, plan organization.DeletionPlan) error {
	spec, err := plan.Spec()
	if err != nil {
		return organization.ErrUnavailable
	}
	digest := plan.Digest()
	var stored []byte
	err = s.operations.source.participant.repository.pool.Raw().QueryRow(ctx, deletionPlanIndexSQL,
		string(spec.Key.TenantID), string(spec.Key.OrganizationID), string(spec.Key.CascadeID), strconv.FormatUint(spec.Key.Generation, 10),
		strconv.FormatUint(spec.OrganizationVersion, 10), strconv.FormatUint(spec.ProfileVersion, 10), spec.ArchivedAt, spec.ConsumerManifestVersion,
		digest[:], string(b.UserID), string(b.CommandID)).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		// A concurrent writer committed the row after this statement's
		// snapshot: read it again with a new statement.
		err = s.operations.source.participant.repository.pool.Raw().QueryRow(ctx, `SELECT plan_digest FROM organization.deletion_plans WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id=$3 AND generation=$4::numeric`,
			string(spec.Key.TenantID), string(spec.Key.OrganizationID), string(spec.Key.CascadeID), strconv.FormatUint(spec.Key.Generation, 10)).Scan(&stored)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return organization.ErrConflict
	}
	if err != nil {
		return storageError(ctx, err)
	}
	if !bytes.Equal(stored, digest[:]) {
		return organization.ErrConflict
	}
	return nil
}

// The inserted row, or the row already indexed for this organization and key
// as of the statement snapshot. A key taken by another organization of the
// tenant returns no row, as does a row a concurrent writer committed later.
const deletionPlanIndexSQL = `WITH inserted AS (
 INSERT INTO organization.deletion_plans(tenant_id,organization_id,cascade_id,generation,organization_version,profile_version,archived_at,consumer_manifest_version,plan_digest,actor_id,command_id,retained_at)
 VALUES($1,$2,$3,$4::numeric,$5::numeric,$6::numeric,$7,$8,$9,$10,$11,clock_timestamp()) ON CONFLICT DO NOTHING RETURNING plan_digest)
SELECT plan_digest FROM inserted
UNION ALL SELECT plan_digest FROM organization.deletion_plans WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id=$3 AND generation=$4::numeric
LIMIT 1`

// indexedPlan reads the retained plan indexed for the organization at
// version with the cited digest, which covers its cascade key, and rebuilds
// it with the current profile's consumers. No such row, or a rebuilt digest
// that differs, is a stale or unknown plan (ErrConflict).
// auditSafeActor reports whether actor fits the kernel's SafeID audit
// attribute syntax: 1 to 64 bytes of [A-Za-z0-9_-].
func auditSafeActor(actor identity.UserID) bool {
	if len(actor) == 0 || len(actor) > 64 {
		return false
	}
	for _, c := range []byte(actor) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// retainedPlan names the actor and command that retained an indexed plan.
type retainedPlan struct {
	actor   identity.UserID
	command identity.CommandID
}

func (s *DeletionPlanService) indexedPlan(ctx context.Context, tenant identity.TenantID, org organization.ID, version uint64, cited organization.DeletionPlanDigest) (organization.DeletionPlan, retainedPlan, error) {
	var cascade, generation, profileVersion, manifest, actor, command string
	var archivedAt time.Time
	err := s.operations.source.participant.repository.pool.Raw().QueryRow(ctx, `SELECT cascade_id,generation::text,profile_version::text,archived_at,consumer_manifest_version,actor_id,command_id FROM organization.deletion_plans WHERE tenant_id=$1 AND organization_id=$2 AND organization_version=$3::numeric AND plan_digest=$4`,
		string(tenant), string(org), strconv.FormatUint(version, 10), cited[:]).Scan(&cascade, &generation, &profileVersion, &archivedAt, &manifest, &actor, &command)
	if errors.Is(err, pgx.ErrNoRows) {
		return organization.DeletionPlan{}, retainedPlan{}, organization.ErrConflict
	}
	if err != nil {
		return organization.DeletionPlan{}, retainedPlan{}, storageError(ctx, err)
	}
	if profileVersion != strconv.FormatUint(s.config.Profile.Version, 10) {
		return organization.DeletionPlan{}, retainedPlan{}, organization.ErrConflict
	}
	n, err := positive(generation)
	if err != nil {
		return organization.DeletionPlan{}, retainedPlan{}, organization.ErrUnavailable
	}
	key := organization.DeletionPlanKey{TenantID: tenant, OrganizationID: org, CascadeID: organization.CascadeID(cascade), Generation: n}
	plan, err := organization.NewDeletionPlan(organization.DeletionPlanSpec{Key: key, OrganizationVersion: version, ProfileVersion: s.config.Profile.Version, ArchivedAt: archivedAt.UTC(), ConsumerManifestVersion: manifest, Consumers: s.config.Profile.Consumers})
	if err != nil {
		return organization.DeletionPlan{}, retainedPlan{}, organization.ErrUnavailable
	}
	if plan.Digest() != cited {
		return organization.DeletionPlan{}, retainedPlan{}, organization.ErrConflict
	}
	commandID, err := identity.ParseCommandID(command)
	if err != nil || string(commandID) != command || actor == "" {
		return organization.DeletionPlan{}, retainedPlan{}, organization.ErrUnavailable
	}
	return plan, retainedPlan{actor: identity.UserID(actor), command: commandID}, nil
}

func (s *DeletionPlanService) intent(r DeletionPlanRequest) (identity.RequestIntent, error) {
	fields := lifecycleOperationFields(organization.LifecycleOperationRequest{OrganizationID: r.Key.OrganizationID, OrganizationVersion: r.OrganizationVersion, Reason: "deletion-plan", Proof: r.Proof}, organization.LifecycleConfig{Version: s.config.Profile.Version, ProofAudience: s.config.Profile.ProofAudience})
	profile := s.config.Profile
	profile.Consumers = slices.Clone(profile.Consumers)
	slices.SortFunc(profile.Consumers, func(a, b organization.DeletionConsumerContract) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	profileWire, err := json.Marshal(profile)
	if err != nil {
		return identity.RequestIntent{}, organization.ErrInvalidInput
	}
	profileDigest := sha256.Sum256(profileWire)
	fields = append(fields, text("deletion-cascade", string(r.Key.CascadeID)), number("deletion-generation", r.Key.Generation), text("deletion-profile", hex.EncodeToString(profileDigest[:])), text("configuration", s.operations.config.ConfigurationID))
	intent, err := identity.NewRequestIntent(fields)
	if err != nil {
		return identity.RequestIntent{}, organization.ErrInvalidInput
	}
	return intent, nil
}

// observe uses the existing password-session/current owner lifecycle read and
// a distinct current delete action decision. No hold-free admission is returned.
// observe checks the plan's exact organization version. With admitted set, it
// also accepts the version one past the plan when that exact plan, by key,
// version and digest, was already admitted.
func (s *DeletionPlanService) observe(ctx context.Context, r DeletionPlanRequest, admitted *organization.DeletionPlanDigest) (identity.UserID, organization.View, error) {
	view, err := s.operations.source.GetLifecycle(ctx, organization.ReadRequest{Authentication: r.Authentication, OrganizationID: r.Key.OrganizationID, CorrelationID: r.CorrelationID})
	if err != nil {
		return "", organization.View{}, err
	}
	if view.LifecycleState != organization.LifecycleArchived || view.Organization.Active || view.Actor.Role != organization.RoleOwner || !view.Actor.Active || view.OwnerCount == 0 {
		return "", organization.View{}, organization.ErrForbidden
	}
	if view.Organization.Version != r.OrganizationVersion && !(admitted != nil && view.Organization.Version == r.OrganizationVersion+1 && s.admittedFor(ctx, r, *admitted)) {
		return "", organization.View{}, organization.ErrConflict
	}
	core := s.operations.source.config.Core
	decision, err := s.operations.source.config.Authorization.Decide(ctx, authorization.DecisionContext{PolicyRevision: authorization.Revision(core.PolicyVersion), CorrelationID: r.CorrelationID, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(view.Actor.UserID)}, Action: authorization.Action(organization.Delete), Resource: authorization.Resource{Type: "organization", ID: authorization.ResourceID(r.Key.OrganizationID), Attributes: authorization.Attributes{"organization.policy-version": authorization.StringValue(strconv.FormatUint(view.Organization.Version, 10))}}, Tenant: authorization.TenantID(r.Key.TenantID), Environment: authorization.Environment{Time: core.Clock.Now()}}})
	if err != nil {
		return "", organization.View{}, operationError(ctx, err)
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(core.PolicyVersion) {
		return "", organization.View{}, organization.ErrForbidden
	}
	return view.Actor.UserID, view, ctx.Err()
}

func (p *deletionPlanInvocation) prepare(ctx context.Context, b kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) (wire []byte, err error) {
	defer func() {
		if err != nil {
			p.failure = err
		}
	}()
	expected, ok := p.intent.Fields()
	actual, actualOK := intent.Fields()
	if !ok || !actualOK || !reflect.DeepEqual(expected, actual) {
		return nil, organization.ErrInvalidInput
	}
	actor, _, err := p.owner.observe(ctx, p.request, nil)
	if err != nil {
		return nil, err
	}
	op := organization.RetainDeletionPlan.Descriptor()
	core := p.service.config.Core
	binding := identity.CommandBinding{CommandID: b.Admission.CommandID, TenantID: p.request.Key.TenantID, UserID: actor, ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, RecordID: string(p.request.Key.OrganizationID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: core.PolicyID, PolicyVersion: core.PolicyVersion, CorrelationID: p.request.CorrelationID}
	// The proof is an identity.organization.delete action proof: check it
	// against the delete operation, while the plan keeps its own binding.
	deletion := organization.Delete.Descriptor()
	check := binding
	check.OperationID, check.SchemaID, check.SchemaVersion = deletion.OperationID, deletion.SchemaID, deletion.SchemaVersion
	version, enrolled, err := mfapg.ReadPasswordSigninFactors(ctx, p.service.participant.repository.pool, check.TenantID, actor, core.MaximumDuration)
	if err != nil {
		return nil, storageError(ctx, err)
	}
	source := p.owner.config.deletionPrimary(enrolled, p.request.Proof.Proof.Method)
	if source == nil || version == 0 {
		return nil, organization.ErrForbidden
	}
	primary, err := source.Prepare(ctx, passwordpg.ActionPrimaryRequest{TenantID: check.TenantID, CommandID: check.CommandID, RecordID: check.RecordID, Session: p.request.Authentication.Bearer, Proof: p.request.Proof, Caller: transferCaller(check, core.Clock.Now())})
	if err != nil {
		return nil, operationError(ctx, err)
	}
	var factors []identity.FeatureField
	if enrolled {
		factors = []identity.FeatureField{
			{Name: "action-primary.actor-factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: version}},
			{Name: "action-primary.target-factor-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: version}},
		}
	}
	if _, err = primary.Command(check, factors); err != nil {
		return nil, operationError(ctx, err)
	}
	var archivedAt time.Time
	err = p.service.participant.repository.pool.Raw().QueryRow(ctx, `SELECT lifecycle_changed_at FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 AND version=$3::numeric AND state='archived'`, string(binding.TenantID), binding.RecordID, strconv.FormatUint(p.request.OrganizationVersion, 10)).Scan(&archivedAt)
	if err != nil {
		return nil, storageError(ctx, err)
	}
	profile := p.owner.config.Profile
	record := deletionPlanRecord{Binding: binding, Plan: organization.DeletionPlanSpec{Key: p.request.Key, OrganizationVersion: p.request.OrganizationVersion, ProfileVersion: profile.Version, ArchivedAt: archivedAt.UTC(), ConsumerManifestVersion: profile.ConsumerManifestVersion, Consumers: profile.Consumers}}
	return sealDeletionPlan(ctx, p.owner.operations.crypto, p.owner.operations.config.Custody.active, p.owner.operations.config.ConfigurationID, b, record, profile)
}

func (p *deletionPlanInvocation) open(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (deletionPlanProjection, error) {
	projection, err := openDeletionPlan(ctx, p.owner.operations.crypto, p.owner.operations.config.ConfigurationID, b, wire, p.request.Key, p.request.OrganizationVersion, p.owner.config.Profile)
	if err != nil {
		return deletionPlanProjection{}, err
	}
	if projection.Binding.PolicyID != p.service.config.Core.PolicyID {
		return deletionPlanProjection{}, organization.ErrUnavailable
	}
	return projection, nil
}

func (p *deletionPlanInvocation) restore(ctx context.Context, b kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	projection, err := p.open(ctx, b, wire)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	return projection.Binding, nil
}

func (DeletionPlanCustody) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.DeletionPlanCustody(redacted)"))
}
func (DeletionPlanCustody) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (DeletionPlanService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.DeletionPlanService(redacted)"))
}
func (DeletionPlanService) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func (DeletionPlanConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.DeletionPlanConfig(redacted)"))
}
func (DeletionPlanConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (DeletionPlanConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (DeletionPlanService) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (DeletionPlanCustody) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// admittedFor reports whether the cited plan's deletion was admitted. The
// organization version moves exactly once at admission, so only then may a
// replay locate the plan one version past it. The digest covers the key.
func (s *DeletionPlanService) admittedFor(ctx context.Context, r DeletionPlanRequest, digest organization.DeletionPlanDigest) bool {
	var admitted bool
	err := s.operations.source.participant.repository.pool.Raw().QueryRow(ctx, `SELECT to_regclass('organization.deletion_cascades') IS NOT NULL`).Scan(&admitted)
	if err != nil || !admitted {
		return false
	}
	err = s.operations.source.participant.repository.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM organization.deletion_cascades WHERE tenant_id=$1 AND organization_id=$2 AND organization_version=$3::numeric AND plan_digest=$4)`,
		string(r.Key.TenantID), string(r.Key.OrganizationID), strconv.FormatUint(r.OrganizationVersion, 10), digest[:]).Scan(&admitted)
	return err == nil && admitted
}
