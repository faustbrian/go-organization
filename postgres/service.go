package postgres

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ServiceConfig supplies actual native owners from the composition's immutable
// registry. Risk must select native protected counters and current lockouts;
// migrations are applied before use. The supplied coordinator is the sole
// transaction/result owner and must register Contributor, Risk, kernel, audit
// and lifecycle outbox. Core and contributor limits/policy must agree exactly.
// These borrowed owners must outlive calls. No background resources are owned.
type ServiceConfig struct {
	Core     organization.Config
	Sessions *session.SessionService
	// TeamSelectionSessions is the separately selected password browser
	// reader. Existing organization operations keep their bearer reader.
	TeamSelectionSessions *session.SessionService
	Authorization         authorization.Service
	Risk                  *riskpg.Repository
	Coordinator           *kernel.Coordinator
	Registry              *kernel.ContributorRegistry
	// LifecycleObservers are told after an archive commits. See
	// LifecycleObserver; nil selects none.
	LifecycleObservers []LifecycleObserver
}

// Service provides native public organization operations without application-
// written domain stores, transaction glue, private authority or retry journals.
// Explicit bearer transport is supported. Active organization selection requires
// ContributorConfig.ActiveOrganization and the selected native session reader;
// cookie/MFA/passkey selection and an HTTP selection handler are not provided.
type Service struct {
	core               *organization.Service
	participant        *Contributor
	config             ServiceConfig
	contributors       []kernel.ContributorDescriptor
	teamPreferences    *sessionpg.Repository
	organizationFields *organization.OrganizationFieldsService
	teamFields         *organization.TeamFieldsService
}

func NewService(p *Contributor, c ServiceConfig) (*Service, error) {
	if p == nil || p.repository == nil || c.Sessions == nil || c.Authorization == nil || c.Risk == nil || c.Coordinator == nil || c.Registry == nil || c.Core.PolicyID != p.config.PolicyID || c.Core.PolicyVersion != p.config.PolicyVersion || c.Core.MaximumMembers != p.config.MaximumMembers || c.Core.MaximumPerUser != p.config.MaximumPerUser || c.Core.MaximumPerTenant != p.config.MaximumPerTenant || c.Core.Teams != p.config.Teams || c.Core.Domains != p.config.Domains || c.Core.DynamicRoles.Fingerprint() != p.config.DynamicRoles.Fingerprint() {
		return nil, organization.ErrInvalidInput
	}
	if (c.Core.OwnerTransferAudience == "") != (p.config.OwnerTransferPrimary == nil) {
		return nil, organization.ErrInvalidInput
	}
	if c.Core.MFAPassword != p.config.MFAPassword {
		return nil, organization.ErrInvalidInput
	}
	if c.Core.Lifecycle != p.config.Lifecycle {
		return nil, organization.ErrInvalidInput
	}
	// This selector composes protected velocity counters, not richer signal
	// providers. Validate the actual native repository's immutable policy so
	// an enabled status/CAPTCHA requirement cannot be silently skipped.
	if (p.teamSelection == nil) != (c.TeamSelectionSessions == nil) {
		return nil, organization.ErrInvalidInput
	}
	var teamPreferences *sessionpg.Repository
	if p.teamSelection != nil {
		var err error
		teamPreferences, err = sessionpg.NewRepository(p.repository.pool, p.config.Session)
		if err != nil {
			return nil, organization.ErrInvalidInput
		}
	}
	if p.selection != nil && c.Risk.ValidateCounterOnlyOperation(risk.Action(organization.ActiveSet)) != nil {
		return nil, organization.ErrInvalidInput
	}
	if p.config.DirectoryImport.valid() && c.Risk.ValidateCounterOnlyOperation(risk.Action(directoryOrganizationImport)) != nil {
		return nil, organization.ErrInvalidInput
	}
	if p.config.OwnerTransferPrimary != nil && !p.config.OwnerTransferPrimary.Matches(string(organization.OwnerTransfer), c.Core.OwnerTransferAudience) {
		return nil, organization.ErrInvalidInput
	}
	if p.config.OwnerTransferTOTPPrimary != nil && !p.config.OwnerTransferTOTPPrimary.Matches(string(organization.OwnerTransfer), c.Core.OwnerTransferAudience) {
		return nil, organization.ErrInvalidInput
	}
	if p.config.OwnerTransferOTPPrimary != nil && !p.config.OwnerTransferOTPPrimary.Matches(string(organization.OwnerTransfer), c.Core.OwnerTransferAudience) {
		return nil, organization.ErrInvalidInput
	}
	if p.config.OwnerTransferSecurityKeyPrimary != nil && !p.config.OwnerTransferSecurityKeyPrimary.Matches(string(organization.OwnerTransfer), c.Core.OwnerTransferAudience) {
		return nil, organization.ErrInvalidInput
	}
	factory := organization.NewService
	if p.selection != nil {
		factory = organization.NewActiveOrganizationService
	}
	core, e := factory(c.Sessions, p.repository, c.Authorization, c.Core)
	if e != nil {
		return nil, e
	}
	c.Core.DynamicRoles.Catalog = slices.Clone(c.Core.DynamicRoles.Catalog)
	selected := []kernel.ContributorDescriptor{}
	counts := map[string]int{}
	for _, d := range c.Registry.Descriptors() {
		switch {
		case d == p.repository.directory.Descriptor(), d == p.Descriptor(), d == c.Risk.Descriptor(), d.Owner == "audit/postgres", d == (kernel.ContributorDescriptor{Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}), p.ssoEvidence != nil && d == (kernel.ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.one-use", Version: 1}):
			selected = append(selected, d)
			counts[d.Owner]++
		}
	}
	owners := 5
	if p.ssoEvidence != nil {
		owners++
	}
	if len(selected) != owners || counts["identity/postgres"] != 1 || counts["organization/postgres"] != 1 || counts["identity/risk/postgres"] != 1 || counts["audit/postgres"] != 1 || counts["outbox/postgres"] != 1 || p.ssoEvidence != nil && counts["capability/postgres"] != 1 {
		return nil, organization.ErrInvalidInput
	}
	service := &Service{core: core, participant: p, config: c, contributors: selected, teamPreferences: teamPreferences}
	if p.config.OrganizationFields != nil {
		service.organizationFields, e = organization.NewOrganizationFieldsService(core, *p.config.OrganizationFields)
		if e != nil {
			return nil, e
		}
	}
	if p.config.TeamFields != nil {
		service.teamFields, e = organization.NewTeamFieldsService(core, *p.config.TeamFields)
		if e != nil {
			return nil, e
		}
	}
	return service, nil
}

// PreparedCommand retains one exact original keyed command and native plan.
// Zero is invalid; copies share immutable bearer custody, not another attempt.
// Preserve this value across bounded Execute retries; preparing again would
// create a different observation and is not an idempotent retry. After expiry
// or an unknown outcome, use Recovery with current authentication instead.
type PreparedCommand struct{ state *preparedState }
type preparedState struct {
	owner                 *Service
	core                  organization.Command
	native                identity.Command
	plan                  kernel.CommandPlan
	binding               identity.CommandBinding
	directoryImportCaller authorization.DecisionContext
}

// Recovery contains only the original exact safe scope, never a bearer/proof.
// Persist it when an operation may outlive the process. It confers no access:
// Recover authenticates the current caller and applies current policy again.
type Recovery struct{ Binding identity.CommandBinding }

func (p PreparedCommand) Recovery() (Recovery, error) {
	if p.state == nil {
		return Recovery{}, organization.ErrInvalidInput
	}
	return Recovery{Binding: p.state.binding}, nil
}
func (PreparedCommand) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.PreparedCommand(redacted)"))
}
func (PreparedCommand) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (PreparedCommand) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (ServiceConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.ServiceConfig(redacted)"))
}
func (ServiceConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (ServiceConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// PrepareCreate authenticates/authorizes, then freezes native privileged counter
// admission and the plan using primary time. Network is a trusted canonical
// full client IP resolved by the embedding transport, not an arbitrary header.
// No organization mutation/reservation occurs until Execute.
func (s *Service) PrepareCreate(ctx context.Context, r organization.CreateRequest, network string) (PreparedCommand, error) {
	if s == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, e := s.core.PrepareCreate(ctx, r)
	if e != nil {
		return PreparedCommand{}, e
	}
	return s.prepare(ctx, c, network)
}
func (s *Service) PrepareAddMember(ctx context.Context, r organization.MemberRequest, network string) (PreparedCommand, error) {
	if s == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, e := s.core.PrepareAddMember(ctx, r)
	if e != nil {
		return PreparedCommand{}, e
	}
	return s.prepare(ctx, c, network)
}

// PrepareUpdateMember authenticates the current owner/administrator and freezes
// an exact active membership's static role/version change with native privileged
// admission. Execute atomically advances membership, scoped authority and the
// organization policy epoch with required protected audit and lifecycle effects.
func (s *Service) PrepareUpdateMember(ctx context.Context, r organization.MemberRequest, network string) (PreparedCommand, error) {
	if s == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, err := s.core.PrepareUpdateMember(ctx, r)
	if err != nil {
		return PreparedCommand{}, err
	}
	return s.prepare(ctx, c, network)
}

// PrepareUpdate freezes a bounded Name/Slug replacement with current owner or
// administrator admission, the expected organization version and native
// privileged counters. Execute performs the sole durable attempt; Recover
// reconciles its exact command without replaying a lost commit response.
func (s *Service) PrepareUpdate(ctx context.Context, r organization.UpdateRequest, network string) (PreparedCommand, error) {
	if s == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, e := s.core.PrepareUpdate(ctx, r)
	if e != nil {
		return PreparedCommand{}, e
	}
	return s.prepare(ctx, c, network)
}
func (s *Service) PrepareRemoveMember(ctx context.Context, r organization.MemberRequest, network string) (PreparedCommand, error) {
	if s == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, e := s.core.PrepareRemoveMember(ctx, r)
	if e != nil {
		return PreparedCommand{}, e
	}
	return s.prepare(ctx, c, network)
}

// PrepareLeaveMember freezes a self-only membership departure, not an
// administrator removal grant. The same coordinator atomically tombstones the
// membership and advances organization/scoped authority with removal effects.
func (s *Service) PrepareLeaveMember(ctx context.Context, r organization.LeaveRequest, network string) (PreparedCommand, error) {
	if s == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, err := s.core.PrepareLeaveMember(ctx, r)
	if err != nil {
		return PreparedCommand{}, err
	}
	return s.prepare(ctx, c, network)
}

func (s *Service) prepare(ctx context.Context, c organization.Command, network string) (PreparedCommand, error) {
	return s.prepareMapped(ctx, c, identity.Command{}, network)
}

func (s *Service) prepareMapped(ctx context.Context, c organization.Command, native identity.Command, network string) (PreparedCommand, error) {
	if ctx == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Core.MaximumDuration)
	defer cancel()
	x, e := c.Input()
	if e != nil {
		return PreparedCommand{}, e
	}
	if x.Session.ValidateAt(s.config.Core.Clock.Now()) != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	if _, mapped := native.Feature(); !mapped {
		native, e = s.participant.MapCommand(c)
		if e != nil {
			return PreparedCommand{}, e
		}
	}
	var at time.Time
	if e = s.participant.repository.pool.Raw().QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&at); e != nil {
		return PreparedCommand{}, storageError(bounded, e)
	}
	native, counters, e := s.config.Risk.PrepareCommandCounters(native, risk.Subject{Actor: string(x.Binding.ActorID), Resource: x.Binding.RecordID, Network: network}, at.UTC())
	if e != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	plan, e := s.plan(native, counters, at.UTC())
	if e != nil {
		return PreparedCommand{}, e
	}
	return PreparedCommand{state: &preparedState{owner: s, core: c, native: native, plan: plan, binding: x.Binding}}, nil
}

func (s *Service) plan(c identity.Command, counters kernel.CommandCounterPlan, now time.Time) (kernel.CommandPlan, error) {
	spec, ok := c.Feature()
	if !ok {
		return kernel.CommandPlan{}, organization.ErrInvalidInput
	}
	n, e := s.participant.decode(c)
	if e != nil {
		return kernel.CommandPlan{}, e
	}
	if n.operation == organization.ActiveSet {
		return s.activeOrganizationPlan(c, counters, now, n)
	}
	if n.operation == organization.TeamActiveSet {
		return s.activeTeamSelectionPlan(c, counters, now, n)
	}
	event, action := events(n.operation)
	actorKind := audit.ActorHuman
	if n.closure != nil {
		// Closure is the reconciler service account's terminal transition: one
		// event for both outcomes; the kernel copies the declared outcome field
		// onto the success audit.
		event, action, actorKind = organization.DeletionClosedEvent, string(organization.DeletionClose), audit.ActorService
	}
	after := commandOrganizationSuccessor(n)
	builder, e := audit.NewBuilder(audit.BuilderConfig{})
	if e != nil {
		return kernel.CommandPlan{}, organization.ErrUnavailable
	}
	b := spec.Binding
	seed, e := builder.Build(audit.RecordInput{OccurredAt: now, Action: action, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: actorKind, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "organization", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "organization", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(n.org.Version, 10), "aggregate.after_version": strconv.FormatUint(after, 10), "retention.class": "protected"}})
	if e != nil {
		return kernel.CommandPlan{}, organization.ErrInvalidInput
	}
	digest, e := kernel.FeatureAuditBindingDigest(b, spec.Operation, "organization", seed)
	if e != nil {
		return kernel.CommandPlan{}, organization.ErrInvalidInput
	}
	plan := kernel.CommandPlan{Contributors: append([]kernel.ContributorDescriptor(nil), s.contributors...), Feature: &kernel.FeatureRegistration{Contributor: s.participant.Descriptor(), Operation: spec.Operation}, SubjectType: "organization", Lifecycle: &kernel.LifecyclePlan{EventType: event, BeforeVersion: n.org.Version, AfterVersion: after}, CommandCounters: &counters, Audits: []kernel.AuditPlan{{EventType: action, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}
	if s.participant.ssoEvidence != nil {
		copy := s.participant.ssoEvidence.plan
		plan.Capability = &copy
	}
	if n.closure != nil {
		// A service account's record command selects no risk counter, so the
		// risk owner takes no part in it.
		plan.CommandCounters = nil
		plan.Contributors = slices.DeleteFunc(plan.Contributors, func(d kernel.ContributorDescriptor) bool { return d == s.config.Risk.Descriptor() })
	}
	return s.config.Coordinator.PrepareCommandPlan(b, c, plan)
}

// Execute attempts the exact prepared mutation once through the native scoped
// UnitOfWork. A repeated identical command reuses the coordinator's receipt;
// it never regenerates IDs, authority, counters, effects or credentials.
//
// A committed archive then notifies the lifecycle observers once.
func (s *Service) Execute(ctx context.Context, p PreparedCommand) (organization.StoreResult, error) {
	result, err := s.execute(ctx, p)
	if err == nil && p.state != nil && organization.Operation(p.state.binding.OperationID) == organization.Archive {
		s.notifyRetired(ctx, p.state.binding.TenantID, result)
	}
	return result, err
}

// execute runs a prepared command without notifying lifecycle observers. The
// keyed OperationService path uses it and notifies once itself, for its first
// run and its exact retries alike.
func (s *Service) execute(ctx context.Context, p PreparedCommand) (organization.StoreResult, error) {
	if s == nil || ctx == nil || p.state == nil || p.state.owner != s {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	u := &unitOfWork{service: s, prepared: p.state}
	if organizationHoldBinding(p.state.binding) || organizationWaiverBinding(p.state.binding) || organization.Operation(p.state.binding.OperationID) == organization.Delete || p.state.binding.OperationID == string(organization.DeletionClose) {
		return u.Execute(ctx, p.state.core)
	}
	if organization.Operation(p.state.binding.OperationID) == directoryOrganizationImport {
		return s.executeDirectoryOrganizationImport(ctx, p.state, u)
	}
	if organization.Operation(p.state.binding.OperationID) == organization.TeamActiveSet {
		return u.Execute(ctx, p.state.core)
	}
	return s.core.Execute(ctx, p.state.core, u)
}

func (s *Service) Get(ctx context.Context, r organization.ReadRequest) (organization.View, error) {
	if s == nil {
		return organization.View{}, organization.ErrInvalidInput
	}
	return s.core.Get(ctx, r)
}
func (s *Service) ListMembers(ctx context.Context, r organization.ReadRequest) (organization.View, error) {
	if s == nil {
		return organization.View{}, organization.ErrInvalidInput
	}
	return s.core.ListMembers(ctx, r)
}

// Recover discloses only the exact original scoped historical outcome after
// native current-session authentication and current recovery authorization.
// Membership operations additionally require the original actor's current
// durable membership; removal cannot become authority via a retained receipt.
// It never rebuilds or executes the original command, renews its expiry or
// reveals bearer material. Unknown remains unknown until primary reconciliation.
func (s *Service) Recover(ctx context.Context, a organization.Authentication, r Recovery) (organization.StoreResult, error) {
	if ctx == nil || s == nil {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	if organization.Operation(r.Binding.OperationID) == organization.ActiveSet {
		return s.recoverActiveOrganization(ctx, a, r.Binding)
	}
	b := r.Binding
	op := organization.Operation(b.OperationID)
	if isLifecycleMutation(op) && s.config.Core.Lifecycle.Version != 1 {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	if isDynamicRoleMutation(op) && s.config.Core.DynamicRoles.Version == 0 {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	if isDomainMutation(op) && s.config.Core.Domains.MaximumClaims == 0 {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	if op == organization.OwnerTransfer && (s.config.Core.OwnerTransferAudience == "" || s.participant.config.OwnerTransferPrimary == nil) {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	if isTeamMutation(op) && s.config.Core.Teams.MaximumTeams == 0 {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	if isTeamLifecycle(op) && s.config.Core.Teams.LifecycleVersion != 1 {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	if b.ValidateFor(s.participant.organizationCommandDescriptor(b)) != nil || b.ActorKind != authorization.SubjectUser || b.PolicyID != s.config.Core.PolicyID || b.PolicyVersion != s.config.Core.PolicyVersion || b.TenantID != a.TenantID {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Core.MaximumDuration)
	defer cancel()
	token, e := session.ParseToken(a.Bearer.Token())
	if e != nil {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	credential, e := session.NewCredential(session.CredentialBearer, token)
	if e != nil {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	observed, e := s.config.Sessions.Get(bounded, session.GetRequest{TenantID: a.TenantID, Credential: credential})
	if e != nil {
		return organization.StoreResult{}, storageError(bounded, e)
	}
	if observed.ValidateAt(s.config.Core.Clock.Now()) != nil {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	original, e := observed.Session.Bindings()
	if e != nil || string(original.UserID) != string(b.ActorID) || original.TenantID != b.TenantID {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	actorBinding := b
	actorBinding.UserID = original.UserID
	if _, _, _, e = originalActorAdmission(s.participant.config, observed.Session, actorBinding); e != nil {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	var admission organization.View
	var holdAdmission privilegedRecovery
	if op != organization.Create {
		var view organization.View
		var readErr error
		if organizationHoldBinding(b) {
			if s.participant.organizationHold == nil {
				return organization.StoreResult{}, organization.ErrForbidden
			}
			owner := s.participant.organizationHold.owner
			current, err := owner.Get(bounded, organization.OrganizationHoldReadRequest{Authentication: a, OrganizationID: organization.ID(b.RecordID), CorrelationID: b.CorrelationID})
			if err != nil {
				return organization.StoreResult{}, err
			}
			holdAdmission = &organizationHoldRecovery{owner: owner, authentication: a, observation: current}
			view = organization.View{Organization: current.Organization, LifecycleState: current.Lifecycle}
		} else if organizationWaiverBinding(b) {
			// A waiver's privacy administrator holds no organization role, and
			// a waiver committed before closure stays recoverable from the
			// tombstone, so its admission reads the organization in any state.
			if s.participant.deletionWaiver == nil {
				return organization.StoreResult{}, organization.ErrForbidden
			}
			waiver := &deletionWaiverRecovery{owner: s.participant.deletionWaiver.owner, authentication: a, organization: organization.ID(b.RecordID)}
			current, err := waiver.read(bounded, b.CorrelationID)
			if err != nil {
				return organization.StoreResult{}, err
			}
			waiver.observation = current
			holdAdmission = waiver
			view = organization.View{Organization: current.Organization, LifecycleState: current.Lifecycle}
		} else if isLifecycleMutation(op) || op == organization.Delete {
			// An admitted deletion keeps the organization archived, so its
			// recovery reads the lifecycle view like archive and restore.
			view, readErr = s.core.GetLifecycle(bounded, organization.ReadRequest{Authentication: a, OrganizationID: organization.ID(b.RecordID), CorrelationID: b.CorrelationID})
		} else if s.participant.operationRestore != nil && (op == organization.CreateTeam || op == organization.UpdateTeam || op == organization.DeleteTeam || op == organization.AddTeamMember || op == organization.RemoveTeamMember || isDynamicRoleCRUDOperation(op) || op == organization.AssignDynamicRole || op == organization.RevokeDynamicRole) || op == organization.RemoveTeamMember && s.participant.naturalTeamRemove || op == organization.DeleteTeam && s.participant.naturalTeamDelete || op == organization.DeleteDynamicRole && s.participant.naturalDynamicRoleDelete || op == organization.RevokeDynamicRole && s.participant.naturalRoleRevoke || op == organization.RevokeDynamicRole && s.participant.naturalTeamRoleRevoke {
			// These opt-in team/role operations require their write action, not an unrelated
			// organization-read grant. This is only an internal admission snapshot:
			// actual action authorization and the existing pre/post-query native
			// session, membership and scoped-authority fences below still apply.
			view, readErr = s.participant.repository.Read(bounded, organization.Query{Operation: organization.Get, TenantID: b.TenantID, ActorID: original.UserID, OrganizationID: organization.ID(b.RecordID)})
		} else {
			view, readErr = s.core.Get(bounded, organization.ReadRequest{Authentication: a, OrganizationID: organization.ID(b.RecordID), CorrelationID: b.CorrelationID})
		}
		if readErr != nil {
			return organization.StoreResult{}, readErr
		}
		admission = view
		// A hold command's recovery was authorized by the legal-hold policy in
		// owner.Get above; its privacy administrator holds no organization role.
		if holdAdmission == nil && (op == organization.Update || op == organization.UpdateMember || op == organization.OwnerTransfer || isTeamMutation(op) || isDomainMutation(op) || isDynamicRoleMutation(op) || isLifecycleMutation(op)) {
			if e = s.authorizeUpdateRecovery(bounded, b, view); e != nil {
				return organization.StoreResult{}, e
			}
		}
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.Core.PolicyVersion), CorrelationID: b.CorrelationID, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.ActorID)}, Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}, Tenant: authorization.TenantID(b.TenantID), Environment: authorization.Environment{Time: s.config.Core.Clock.Now()}}}
	u := &unitOfWork{service: s, recovery: &recoveryInput{binding: b, caller: caller, observed: observed, credential: credential, organization: admission.Organization, member: admission.Actor, organizationHold: holdAdmission, lifecycle: holdAdmission != nil || op == organization.Delete}}
	return u.Recover(bounded, b.CommandID)
}

// Historical disclosure is not a mutation grant. A successful owner transfer
// demotes its original actor to member, so its exact metadata-only recovery
// requires current membership and action policy, not renewed owner authority.
// An exact self-role change has the same disclosure rule after self-demotion;
// it never grants access to another target's history or mutation authority.
// Other management outcomes retain their current owner/administrator requirement.
func (s *Service) authorizeUpdateRecovery(ctx context.Context, b identity.CommandBinding, view organization.View) (err error) {
	defer func() {
		if recover() != nil {
			err = organization.ErrUnavailable
		}
	}()
	selfRoleHistory := organization.Operation(b.OperationID) == organization.UpdateMember && b.UserID == identity.UserID(b.ActorID)
	if isLifecycleMutation(organization.Operation(b.OperationID)) && view.Actor.Role != organization.RoleOwner {
		return organization.ErrForbidden
	}
	if organization.Operation(b.OperationID) != organization.OwnerTransfer && !selfRoleHistory && view.Actor.Role != organization.RoleOwner && view.Actor.Role != organization.RoleAdministrator {
		return organization.ErrForbidden
	}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.Core.PolicyVersion), CorrelationID: b.CorrelationID, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.ActorID)}, Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "organization", ID: authorization.ResourceID(b.RecordID), Attributes: authorization.Attributes{"organization.policy-version": authorization.StringValue(strconv.FormatUint(view.Organization.Version, 10))}}, Tenant: authorization.TenantID(b.TenantID), Environment: authorization.Environment{Time: s.config.Core.Clock.Now()}}}
	decision, err := s.config.Authorization.Decide(ctx, caller)
	if err != nil {
		return storageError(ctx, err)
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if decision.Outcome != authorization.Allow || decision.Revision != caller.PolicyRevision {
		return organization.ErrForbidden
	}
	return nil
}

type recoveryInput struct {
	binding          identity.CommandBinding
	caller           authorization.DecisionContext
	observed         session.GetResult
	credential       session.Credential
	organization     organization.Organization
	member           organization.Member
	leave            *leaveRecoveryAdmission
	lifecycle        bool
	organizationHold privilegedRecovery
}

// Recovery policy callbacks are not authority leases. Re-read the submitted
// credential through the native session owner and compare the exact primary
// organization/member admission after callbacks, without recursively invoking
// policy or renewing the original recovery observation's validity interval.
func (s *Service) revalidateRecovery(ctx context.Context, r *recoveryInput) error {
	if r.organizationHold != nil {
		if err := r.organizationHold.check(ctx, r.binding.CorrelationID); err != nil {
			return err
		}
	}
	if r.observed.ValidateAt(s.config.Core.Clock.Now()) != nil {
		return organization.ErrForbidden
	}
	b := r.binding
	current, err := s.config.Sessions.Get(ctx, session.GetRequest{TenantID: b.TenantID, Credential: r.credential})
	if err != nil {
		return storageError(ctx, err)
	}
	if current.ValidateAt(s.config.Core.Clock.Now()) != nil {
		return organization.ErrForbidden
	}
	bound, err := current.Session.Bindings()
	if err != nil || bound.TenantID != b.TenantID || string(bound.UserID) != string(b.ActorID) {
		return organization.ErrForbidden
	}
	actorBinding := b
	actorBinding.UserID = bound.UserID
	if _, _, _, err = originalActorAdmission(s.participant.config, current.Session, actorBinding); err != nil {
		return organization.ErrForbidden
	}
	if r.leave != nil {
		if err := s.revalidateLeaveRecovery(ctx, b, *r.leave); err != nil {
			return err
		}
	} else if r.organization.Version != 0 && r.organizationHold == nil {
		// A hold command's privacy administrator has no membership; its
		// recovery admission rechecked the hold observation above.
		view, err := s.participant.repository.Read(ctx, organization.Query{Operation: organization.Get, TenantID: b.TenantID, ActorID: identity.UserID(b.ActorID), OrganizationID: organization.ID(b.RecordID), Lifecycle: r.lifecycle || isLifecycleMutation(organization.Operation(b.OperationID))})
		if err != nil {
			return err
		}
		if view.Organization != r.organization || view.Actor != r.member {
			return organization.ErrForbidden
		}
		scope, err := OrganizationAuthorityScope(b.TenantID, view.Organization.ID, view.Actor.UserID)
		if err != nil {
			return err
		}
		store, err := authority.NewAuthorityStore(s.participant.repository.pool.Raw(), s.participant.repository.maximum)
		if err != nil {
			return organization.ErrUnavailable
		}
		live, err := store.Get(ctx, scope)
		if err != nil {
			return publicTeamAuthorityError(err)
		}
		if live.Version != view.Actor.AuthorizationVersion {
			return organization.ErrForbidden
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	now := s.config.Core.Clock.Now()
	if current.ValidateAt(now) != nil || r.observed.ValidateAt(now) != nil {
		return organization.ErrForbidden
	}
	return nil
}

type unitOfWork struct {
	service  *Service
	prepared *preparedState
	recovery *recoveryInput
}

var _ organization.UnitOfWork = (*unitOfWork)(nil)

func (u *unitOfWork) Execute(ctx context.Context, c organization.Command) (organization.StoreResult, error) {
	if u == nil || u.service == nil || u.prepared == nil || c != u.prepared.core || ctx == nil {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	s, p := u.service, u.prepared
	reservation, receipt, e := s.config.Coordinator.ReserveCommand(ctx, p.binding, p.native, p.plan)
	if e != nil || reservation == (kernel.Reservation{}) {
		if (organizationHoldBinding(p.binding) || organizationWaiverBinding(p.binding)) && e == nil && (receipt.Outcome == identity.CommitOutcomeCommitted || receipt.Outcome == identity.CommitOutcomeNotCommitted) {
			bearer, ok := p.native.SessionToken()
			if !ok {
				return organization.StoreResult{}, organization.ErrForbidden
			}
			return s.Recover(ctx, organization.Authentication{TenantID: p.binding.TenantID, Bearer: bearer}, Recovery{Binding: p.binding})
		}
		if (receipt.Outcome == identity.CommitOutcomeCommitted || receipt.Outcome == identity.CommitOutcomeNotCommitted) && organization.Operation(p.binding.OperationID) == directoryOrganizationImport {
			bearer, ok := p.native.SessionToken()
			if !ok {
				return organization.StoreResult{}, organization.ErrForbidden
			}
			return s.RecoverDirectoryOrganizationImport(ctx, organization.Authentication{TenantID: p.binding.TenantID, Bearer: bearer},
				p.directoryImportCaller, Recovery{Binding: p.binding})
		}
		if (p.binding.OperationID == string(organization.ActiveSet) || p.binding.OperationID == string(organization.UpdateMember) || isDomainMutation(organization.Operation(p.binding.OperationID)) || isDynamicRoleMutation(organization.Operation(p.binding.OperationID)) || isLifecycleMutation(organization.Operation(p.binding.OperationID))) && e == nil && receipt.Outcome != identity.CommitOutcomeInvalid {
			// Terminal replay skips Apply's protected admission. Use current
			// session/membership/action/query authority for historical disclosure,
			// including self-demotion, domain custody and custom roles, never the old manager
			// role or source session as a lease.
			x, err := c.Input()
			if err != nil {
				return organization.StoreResult{}, err
			}
			return s.Recover(ctx, organization.Authentication{TenantID: p.binding.TenantID, Bearer: x.Bearer}, Recovery{Binding: p.binding})
		}
		return mutationResult(p.binding, receipt), e
	}
	w, e := s.config.Coordinator.Begin(ctx, reservation)
	if e != nil {
		return mutationResult(p.binding, unknown(p.binding)), e
	}
	defer s.config.Coordinator.Abort(w, identity.UnavailableError{})
	receipt, e = s.config.Coordinator.ApplyFeature(ctx, w, p.native)
	if e != nil {
		receipt, e = s.config.Coordinator.Abort(w, e)
		return mutationResult(p.binding, receipt), e
	}
	receipt, e = s.config.Coordinator.Commit(w, receipt)
	return mutationResult(p.binding, receipt), e
}

func (u *unitOfWork) Recover(ctx context.Context, id identity.CommandID) (organization.StoreResult, error) {
	if u == nil || u.service == nil || u.recovery == nil || ctx == nil || u.recovery.binding.CommandID != id {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	r := u.recovery
	s := u.service
	if err := s.revalidateRecovery(ctx, r); err != nil {
		return organization.StoreResult{}, err
	}
	b := r.binding
	q := identity.RecoveryQuery{CommandID: id, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
	var receipt identity.CommandResult
	var e error
	if s.participant.operationRestore != nil && (organization.Operation(b.OperationID) == organization.Create || organization.Operation(b.OperationID) == organization.Update || organization.Operation(b.OperationID) == organization.AddMember || organization.Operation(b.OperationID) == organization.UpdateMember || organization.Operation(b.OperationID) == organization.OwnerTransfer || organization.Operation(b.OperationID) == organization.CreateTeam || organization.Operation(b.OperationID) == organization.AddTeamMember || organization.Operation(b.OperationID) == organization.UpdateTeam || organization.Operation(b.OperationID) == organization.CreateDynamicRole || organization.Operation(b.OperationID) == organization.UpdateDynamicRole || organization.Operation(b.OperationID) == organization.AssignDynamicRole || isLifecycleMutation(organization.Operation(b.OperationID))) {
		// Only the facade's exact invocation participant opts into real mapped
		// original recovery. Reuse these current native disclosure fences; a
		// mapping with no journal remains Unknown, never a reexecution grant.
		feature := kernel.FeatureRegistration{Contributor: s.participant.Descriptor(), Operation: s.participant.organizationCommandDescriptor(b)}
		receipt, e = s.config.Coordinator.RecoverPreparedFeatureCommand(ctx, q, r.caller, feature, s.participant)
	} else {
		receipt, e = s.config.Coordinator.RecoverFeatureCommand(ctx, q, r.caller)
	}
	if err := s.revalidateRecovery(ctx, r); err != nil {
		return organization.StoreResult{}, err
	}
	if receipt.Outcome != identity.CommitOutcomeInvalid && receipt.Binding != b {
		return organization.StoreResult{}, organization.ErrUnavailable
	}
	return mutationResult(b, receipt), e
}

func mutationResult(b identity.CommandBinding, r identity.CommandResult) organization.StoreResult {
	if op := organization.Operation(b.OperationID); op == organization.ActiveSet || op == organization.TeamActiveSet {
		return organization.StoreResult{Receipt: r, MemberID: b.UserID}
	}
	return organization.StoreResult{Receipt: r, OrganizationID: organization.ID(b.RecordID), MemberID: b.UserID}
}
func unknown(b identity.CommandBinding) identity.CommandResult {
	op := organization.Operation(b.OperationID).Descriptor()
	if organizationHoldBinding(b) {
		op = organization.OrganizationHoldOperation()
	}
	if organizationWaiverBinding(b) {
		op = organization.DeletionWaiverOperation()
	}
	if b.SchemaID == organizationFieldsCommandSchema {
		op = organizationFieldsDescriptor(organization.Operation(b.OperationID))
	}
	if b.SchemaID == teamFieldsCommandSchema {
		op = teamFieldsDescriptor(organization.Operation(b.OperationID))
	}
	if b.SchemaID == memberRolesCommandSchema {
		op = memberRolesDescriptor(organization.Operation(b.OperationID))
	}
	if organization.Operation(b.OperationID) == directoryOrganizationImport {
		op = directoryOrganizationImportOperation()
	}
	if organization.Operation(b.OperationID) == organization.TeamActiveSet {
		op = session.TeamSelectionOperation()
	}
	return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: op}}
}
