package postgres

import (
	"context"
	"reflect"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

type activeTeamAdmission struct {
	original session.GetResult
	spec     session.SessionSpec
	until    time.Time
}

func activeTeamIntent(r organization.TeamActiveSetRequest) []identity.FeatureField {
	selection := "none"
	if r.TeamID.Present {
		selection = "selected"
	}
	return []identity.FeatureField{text("active-team.session", r.SessionID), text("active-team.selection", selection), text("active-team.team", string(r.TeamID.Value))}
}

// TeamActiveSet changes the exact authenticated browser session's preference.
// The trusted shared safe-rate callback runs once after current cookie, CSRF
// and action admission, before request-key history. Matching keys reconcile the
// original command without replaying it, then disclose the current eligible
// preference rather than the historical command's target. No session activity,
// authority, authentication generation or lifetime is changed.
func (s *OperationService) TeamActiveSet(ctx context.Context, req organization.TeamActiveSetRequest, network string, admit func(context.Context, identity.UserID) error) (out organization.TeamActiveSetResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = organization.TeamActiveSetResult{}, organization.ErrUnavailable
		}
	}()
	if s == nil || s.state == nil || ctx == nil || admit == nil || req.Validate() != nil {
		return out, organization.ErrInvalidInput
	}
	state := s.state()
	if state.source == nil || state.source.participant == nil || state.source.participant.teamSelection == nil || state.source.teamPreferences == nil || state.source.config.TeamSelectionSessions == nil {
		return out, organization.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, state.source.config.Core.MaximumDuration)
	defer cancel()
	var admission activeTeamAdmission
	p := &operationInvocation{state: state, op: organization.TeamActiveSet, teamSelectionCSRF: &req.Authentication.CSRF}
	p.prepareNative = func(ctx context.Context, service *Service, id identity.CommandID) (PreparedCommand, error) {
		return service.prepareActiveTeamSelection(ctx, req, id, admission)
	}
	result, err := state.keyedForPrincipal(ctx, req.Authentication.TenantID, req.IdempotencyKey, activeTeamIntent(req), network, p,
		func(ctx context.Context) (identity.UserID, error) {
			var err error
			admission, err = state.source.admitActiveTeamSelection(ctx, req)
			if err != nil {
				return "", err
			}
			if err = admit(ctx, admission.spec.UserID); err != nil {
				return "", err
			}
			if err = state.source.revalidateActiveTeamSelection(ctx, req, admission); err != nil {
				return "", err
			}
			return admission.spec.UserID, nil
		},
		func(ctx context.Context, service *Service, binding identity.CommandBinding) (organization.StoreResult, error) {
			return service.recoverActiveTeamSelection(ctx, req, binding)
		})
	if err != nil {
		return out, err
	}
	if result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		switch result.Receipt.Outcome {
		case identity.CommitOutcomeConflict, identity.CommitOutcomeNotCommitted:
			return out, organization.ErrConflict
		case identity.CommitOutcomeUnknown, identity.CommitOutcomeInProgress:
			return out, identity.UnknownCommitError{CommandID: result.Receipt.Binding.CommandID}
		default:
			return out, organization.ErrUnavailable
		}
	}
	binding := result.Receipt.Binding
	if result.Receipt.Validate() != nil || binding.ValidateFor(session.TeamSelectionOperation()) != nil || binding.TenantID != admission.spec.TenantID || binding.UserID != admission.spec.UserID || binding.ActorID != identity.ActorID(admission.spec.UserID) || binding.RecordID != req.SessionID || binding.PolicyID != state.source.config.Core.PolicyID || binding.PolicyVersion != state.source.config.Core.PolicyVersion || result.Receipt.Feature == nil || result.Receipt.Feature.Operation != session.TeamSelectionOperation() {
		return out, organization.ErrUnavailable
	}
	return p.service.discloseActiveTeamSelection(ctx, req, admission)
}

func (s *Service) activeTeamCaller(ctx context.Context, req organization.TeamActiveSetRequest) (session.GetResult, session.SessionSpec, error) {
	if s == nil || ctx == nil || s.participant == nil || s.participant.config.ActiveTeam == nil || s.config.TeamSelectionSessions == nil {
		return session.GetResult{}, session.SessionSpec{}, organization.ErrForbidden
	}
	token, err := session.ParseToken(req.Authentication.Cookie.Token())
	if err != nil {
		return session.GetResult{}, session.SessionSpec{}, organization.ErrForbidden
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return session.GetResult{}, session.SessionSpec{}, organization.ErrForbidden
	}
	original, err := s.config.TeamSelectionSessions.Get(ctx, session.GetRequest{TenantID: req.Authentication.TenantID, Credential: credential})
	if err != nil {
		return session.GetResult{}, session.SessionSpec{}, operationError(ctx, err)
	}
	spec, err := original.Session.Bindings()
	if err != nil || original.ValidateAt(s.config.Core.Clock.Now()) != nil || spec.TenantID != req.Authentication.TenantID || spec.SessionID != req.SessionID {
		return session.GetResult{}, session.SessionSpec{}, organization.ErrForbidden
	}
	binding := identity.CommandBinding{TenantID: spec.TenantID, UserID: spec.UserID, ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, RecordID: spec.SessionID}
	// This explicit native profile rejects unsupported organization/browser or
	// factor combinations; a structural vector is never substitute authority.
	if _, _, _, err := sessionpg.OriginalOrganizationPasswordSessionAdmission(s.participant.config.Profile, original.Session, binding); err != nil {
		return session.GetResult{}, session.SessionSpec{}, organization.ErrForbidden
	}
	csrf := session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}
	if original.Session.CSRFState().Check(csrf, req.Authentication.CSRF, s.participant.config.ActiveTeam.CSRFKey) != nil {
		return session.GetResult{}, session.SessionSpec{}, organization.ErrForbidden
	}
	return original, spec, nil
}

func (s *Service) authorizeActiveTeamSelection(ctx context.Context, req organization.TeamActiveSetRequest, spec session.SessionSpec) error {
	decision, err := s.config.Authorization.Decide(ctx, authorization.DecisionContext{
		PolicyRevision: authorization.Revision(s.config.Core.PolicyVersion), CorrelationID: req.CorrelationID,
		Request: authorization.Request{Tenant: authorization.TenantID(spec.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(spec.UserID)},
			Action: authorization.Action(organization.TeamActiveSet), Resource: authorization.Resource{Type: "session", ID: authorization.ResourceID(spec.SessionID)}, Environment: authorization.Environment{Time: s.config.Core.Clock.Now()}},
	})
	if err != nil {
		return operationError(ctx, err)
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(s.config.Core.PolicyVersion) {
		return organization.ErrForbidden
	}
	return nil
}

func (s *Service) admitActiveTeamSelection(ctx context.Context, req organization.TeamActiveSetRequest) (activeTeamAdmission, error) {
	start := s.config.Core.Clock.Now()
	original, spec, err := s.activeTeamCaller(ctx, req)
	if err != nil {
		return activeTeamAdmission{}, err
	}
	if err := s.authorizeActiveTeamSelection(ctx, req, spec); err != nil {
		return activeTeamAdmission{}, err
	}
	until := original.ValidUntil()
	if limit := start.Add(20 * time.Second); limit.Before(until) {
		until = limit
	}
	// The native field codec requires database precision. Shorten this first
	// observation; later authentication must never renew its admission window.
	until = until.UTC().Truncate(time.Microsecond)
	admission := activeTeamAdmission{original: original, spec: spec, until: until}
	if err := s.revalidateActiveTeamSelection(ctx, req, admission); err != nil {
		return activeTeamAdmission{}, err
	}
	return admission, nil
}

func (s *Service) revalidateActiveTeamSelection(ctx context.Context, req organization.TeamActiveSetRequest, admitted activeTeamAdmission) error {
	now := s.config.Core.Clock.Now()
	if err := ctx.Err(); err != nil {
		return err
	}
	if admitted.original.ValidateAt(now) != nil || !now.Before(admitted.until) {
		return organization.ErrForbidden
	}
	current, _, err := s.activeTeamCaller(ctx, req)
	if err != nil {
		return err
	}
	before, err := sessionpg.OriginalSessionFields(admitted.original.Session)
	if err != nil {
		return organization.ErrForbidden
	}
	after, err := sessionpg.OriginalSessionFields(current.Session)
	if err != nil || !reflect.DeepEqual(before, after) || admitted.original.ValidateAt(s.config.Core.Clock.Now()) != nil || !s.config.Core.Clock.Now().Before(admitted.until) {
		return organization.ErrForbidden
	}
	return ctx.Err()
}

func (s *Service) prepareActiveTeamSelection(ctx context.Context, req organization.TeamActiveSetRequest, id identity.CommandID, admitted activeTeamAdmission) (PreparedCommand, error) {
	if err := s.revalidateActiveTeamSelection(ctx, req, admitted); err != nil {
		return PreparedCommand{}, err
	}
	original := admitted.spec
	vector, err := original.Authority.Bindings()
	if err != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	selection := session.ActiveTeamSelection{TenantID: original.TenantID, SessionID: original.SessionID, SessionVersion: session.SessionVersion(original.Version)}
	var observed ActiveTeamSelection
	if req.TeamID.Present {
		selectedOrganization := organization.ID("")
		if vector.Organization.Present {
			selectedOrganization = organization.ID(vector.ActiveOrganizationID)
		}
		observed, err = s.participant.repository.ReadActiveTeamSelection(ctx, original.TenantID, original.UserID, selectedOrganization, req.TeamID.Value)
		if err != nil {
			return PreparedCommand{}, operationError(ctx, err)
		}
		selection.OrganizationID, selection.TeamID = string(observed.Organization.ID), string(observed.Team.ID)
	}
	preference, err := s.teamPreferences.ReadTeamSelection(ctx, admitted.original.Session)
	if err != nil {
		return PreparedCommand{}, operationError(ctx, err)
	}
	op := session.TeamSelectionOperation()
	binding := identity.CommandBinding{CommandID: id, TenantID: original.TenantID, UserID: original.UserID, ActorID: identity.ActorID(original.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: original.SessionID,
		PolicyID: s.config.Core.PolicyID, PolicyVersion: s.config.Core.PolicyVersion, CorrelationID: req.CorrelationID}
	transition, err := session.NewTeamSelectionCommand(binding, admitted.original.Session, selection)
	if err != nil {
		return PreparedCommand{}, organization.ErrForbidden
	}
	fields, err := sessionpg.TeamSelectionFields(transition, admitted.until, preference.PreferenceVersion)
	if err != nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	authorityFields, err := activeTeamSelectionAuthorityFields(observed)
	if err != nil {
		return PreparedCommand{}, err
	}
	fields = append(fields, authorityFields...)
	command, err := identity.NewFeatureSessionCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}, req.Authentication.Cookie)
	if err != nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	if err := s.revalidateActiveTeamSelection(ctx, req, admitted); err != nil {
		return PreparedCommand{}, err
	}
	var now time.Time
	if err := s.participant.repository.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return PreparedCommand{}, storageError(ctx, err)
	}
	if !now.Before(admitted.until) {
		return PreparedCommand{}, organization.ErrForbidden
	}
	decoded, err := s.participant.decode(command)
	if err != nil {
		return PreparedCommand{}, err
	}
	plan, err := s.activeTeamSelectionPlan(command, kernel.CommandCounterPlan{}, now.UTC(), decoded)
	if err != nil {
		return PreparedCommand{}, err
	}
	return PreparedCommand{state: &preparedState{owner: s, native: command, binding: binding, plan: plan}}, nil
}

func (s *Service) recoverActiveTeamSelection(ctx context.Context, req organization.TeamActiveSetRequest, binding identity.CommandBinding) (organization.StoreResult, error) {
	if binding.ValidateFor(session.TeamSelectionOperation()) != nil || binding.TenantID != req.Authentication.TenantID || binding.RecordID != req.SessionID || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) || binding.PolicyID != s.config.Core.PolicyID || binding.PolicyVersion != s.config.Core.PolicyVersion {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	admission, err := s.admitActiveTeamSelection(ctx, req)
	if err != nil || admission.spec.UserID != binding.UserID {
		if err == nil {
			err = organization.ErrForbidden
		}
		return organization.StoreResult{}, err
	}
	query := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(s.config.Core.PolicyVersion), CorrelationID: req.CorrelationID,
		Request: authorization.Request{Tenant: authorization.TenantID(binding.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(binding.UserID)},
			Action: authorization.Action(organization.TeamActiveSet), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.UserID)}, Environment: authorization.Environment{Time: s.config.Core.Clock.Now()}}}
	feature := kernel.FeatureRegistration{Contributor: s.participant.Descriptor(), Operation: session.TeamSelectionOperation()}
	receipt, err := s.config.Coordinator.RecoverPreparedFeatureCommand(ctx, query, caller, feature, s.participant)
	if fence := s.revalidateActiveTeamSelection(ctx, req, admission); fence != nil {
		return organization.StoreResult{}, fence
	}
	if receipt.Outcome != identity.CommitOutcomeInvalid && receipt.Binding != binding {
		return organization.StoreResult{}, organization.ErrUnavailable
	}
	return mutationResult(binding, receipt), operationError(ctx, err)
}

func (s *Service) discloseActiveTeamSelection(ctx context.Context, req organization.TeamActiveSetRequest, admitted activeTeamAdmission) (organization.TeamActiveSetResult, error) {
	if err := s.revalidateActiveTeamSelection(ctx, req, admitted); err != nil {
		return organization.TeamActiveSetResult{}, err
	}
	if err := s.authorizeActiveTeamSelection(ctx, req, admitted.spec); err != nil {
		return organization.TeamActiveSetResult{}, err
	}
	current, err := s.teamPreferences.ReadTeamSelection(ctx, admitted.original.Session)
	if err != nil {
		return organization.TeamActiveSetResult{}, operationError(ctx, err)
	}
	var observed ActiveTeamSelection
	if current.Selection.TeamID != "" {
		if _, err := identity.ParseSubjectID(current.Selection.TeamID); err != nil {
			return organization.TeamActiveSetResult{}, organization.ErrUnavailable
		}
		observed, err = s.participant.repository.ReadActiveTeamSelection(ctx, admitted.spec.TenantID, admitted.spec.UserID, organization.ID(current.Selection.OrganizationID), organization.ID(current.Selection.TeamID))
		if err != nil {
			return organization.TeamActiveSetResult{}, operationError(ctx, err)
		}
	}
	if err := s.revalidateActiveTeamSelection(ctx, req, admitted); err != nil {
		return organization.TeamActiveSetResult{}, err
	}
	if err := s.authorizeActiveTeamSelection(ctx, req, admitted.spec); err != nil {
		return organization.TeamActiveSetResult{}, err
	}
	latest, err := s.teamPreferences.ReadTeamSelection(ctx, admitted.original.Session)
	if err != nil {
		return organization.TeamActiveSetResult{}, operationError(ctx, err)
	}
	if latest != current {
		return organization.TeamActiveSetResult{}, organization.ErrConflict
	}
	if current.Selection.TeamID != "" {
		latestAuthority, err := s.participant.repository.ReadActiveTeamSelection(ctx, admitted.spec.TenantID, admitted.spec.UserID, organization.ID(current.Selection.OrganizationID), organization.ID(current.Selection.TeamID))
		if err != nil {
			return organization.TeamActiveSetResult{}, operationError(ctx, err)
		}
		if latestAuthority != observed {
			return organization.TeamActiveSetResult{}, organization.ErrForbidden
		}
	}
	if admitted.original.ValidateAt(s.config.Core.Clock.Now()) != nil || !s.config.Core.Clock.Now().Before(admitted.until) {
		return organization.TeamActiveSetResult{}, organization.ErrForbidden
	}
	if err := ctx.Err(); err != nil {
		return organization.TeamActiveSetResult{}, err
	}
	selection := organization.ActiveTeamSelection{SessionID: admitted.spec.SessionID}
	if current.Selection.TeamID != "" {
		selection.TeamID = organization.OptionalTeamID{Present: true, Value: organization.ID(current.Selection.TeamID)}
	}
	return organization.TeamActiveSetResult{Selection: selection}, nil
}
