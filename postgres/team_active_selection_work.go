package postgres

import (
	"context"
	"crypto/subtle"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

const activeTeamSelectionEvent = "session.team_selection_changed.v1"

type activeTeamMutation struct {
	transition      session.TeamSelectionCommand
	selection       session.ActiveTeamSelection
	authority       ActiveTeamSelection
	expectedVersion uint64
}

func (p *Contributor) decodeActiveTeamSelection(spec identity.FeatureCommandSpec) (nativeCommand, error) {
	bad := func() (nativeCommand, error) { return nativeCommand{}, organization.ErrInvalidInput }
	if p == nil || p.teamSelection == nil || p.config.ActiveTeam == nil || spec.Operation != session.TeamSelectionOperation() || spec.Binding.UserID != identity.UserID(spec.Binding.ActorID) {
		return bad()
	}
	transition, until, version, err := sessionpg.TeamSelectionFromFields(spec.Binding, spec.Fields)
	if err != nil {
		return bad()
	}
	intent, err := transition.Bindings()
	if err != nil {
		return bad()
	}
	for _, field := range spec.Fields {
		switch {
		case strings.HasPrefix(field.Name, "source-session."), strings.HasPrefix(field.Name, "team.selection."), strings.HasPrefix(field.Name, activeTeamSelectionAuthorityPrefix):
		default:
			return bad()
		}
	}
	observed, err := decodeActiveTeamSelectionAuthority(spec, intent.Selection)
	if err != nil {
		return bad()
	}
	if _, _, _, err := originalOrganizationSessionAdmission(p.config, intent.Source, spec.Binding); err != nil {
		return bad()
	}
	csrf, err := intent.Source.CSRFState().Bindings()
	if err != nil || csrf.KeyVersion != p.config.ActiveTeam.CSRFKey.Version() {
		return bad()
	}
	return nativeCommand{
		spec: spec, operation: organization.TeamActiveSet, original: intent.Source, until: until,
		activeTeam: &activeTeamMutation{transition: transition, selection: intent.Selection, authority: observed, expectedVersion: version},
	}, nil
}

func (p *Contributor) validateActiveTeamSelectionPlan(c nativeCommand, plan kernel.CommandPlan) error {
	if c.activeTeam == nil || plan.Feature == nil || plan.Feature.Contributor != p.Descriptor() || plan.Feature.Operation != session.TeamSelectionOperation() ||
		plan.SubjectType != "session" || plan.Lifecycle == nil || plan.Lifecycle.EventType != activeTeamSelectionEvent ||
		plan.Lifecycle.BeforeVersion != c.activeTeam.expectedVersion || plan.Lifecycle.AfterVersion != c.activeTeam.expectedVersion+1 ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != string(organization.TeamActiveSet) || plan.Audits[0].RetentionClass != "protected" ||
		!plan.Audits[0].Required || plan.Audits[0].SchemaVersion != 1 || plan.Audits[0].RequiredRecordCount != 1 ||
		plan.Audits[0].MaxRecordBytes != 16384 || plan.Audits[0].MaxAggregateBytes != 16384 || plan.Audits[0].RetentionPolicyVersion != 1 ||
		plan.Capability != nil || plan.Delivery != nil || plan.CommandCounters != nil {
		return organization.ErrInvalidInput
	}
	return nil
}

func (s *Service) activeTeamSelectionPlan(command identity.Command, _ kernel.CommandCounterPlan, now time.Time, n nativeCommand) (kernel.CommandPlan, error) {
	if n.activeTeam == nil {
		return kernel.CommandPlan{}, organization.ErrInvalidInput
	}
	b, before := n.spec.Binding, n.activeTeam.expectedVersion
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, organization.ErrUnavailable
	}
	seed, err := builder.Build(audit.RecordInput{
		OccurredAt: now, Action: string(organization.TeamActiveSet), Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: "session", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{
			"command.id": string(b.CommandID), "aggregate.type": "session", "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(before, 10), "aggregate.after_version": strconv.FormatUint(before+1, 10), "retention.class": "protected",
		},
	})
	if err != nil {
		return kernel.CommandPlan{}, organization.ErrInvalidInput
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, n.spec.Operation, "session", seed)
	if err != nil {
		return kernel.CommandPlan{}, organization.ErrInvalidInput
	}
	// Safe admission already ran at the shared callback. The kernel admits a
	// native risk participant only with its matching protected risk input.
	contributors := make([]kernel.ContributorDescriptor, 0, len(s.contributors))
	for _, contributor := range s.contributors {
		if contributor != s.config.Risk.Descriptor() {
			contributors = append(contributors, contributor)
		}
	}
	return s.config.Coordinator.PrepareCommandPlan(b, command, kernel.CommandPlan{
		Contributors: contributors,
		Feature:      &kernel.FeatureRegistration{Contributor: s.participant.Descriptor(), Operation: n.spec.Operation}, SubjectType: "session",
		Lifecycle: &kernel.LifecyclePlan{EventType: activeTeamSelectionEvent, BeforeVersion: before, AfterVersion: before + 1},
		Audits:    []kernel.AuditPlan{{EventType: string(organization.TeamActiveSet), SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}},
	})
}

func (p *Contributor) requireActiveTeamSelectionSource(ctx context.Context, w kernel.Work, c nativeCommand, command identity.Command) error {
	if ctx == nil || p == nil || p.teamSelection == nil || p.config.ActiveTeam == nil || p.teamSelectionCSRF == nil || c.activeTeam == nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, command); err != nil {
		return err
	}
	original, err := c.original.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	borrowed, present := command.SessionToken()
	if !present {
		return identity.ForbiddenError{}
	}
	token, err := session.ParseToken(borrowed.Token())
	key, present := p.config.LookupKeys[original.Lookup.KeyVersion]
	if err != nil || !present {
		return identity.ForbiddenError{}
	}
	digest, err := token.Digest(key, string(original.TenantID))
	if err != nil || digest.KeyVersion != original.Lookup.KeyVersion || subtle.ConstantTimeCompare(digest.Sum[:], original.Lookup.Sum[:]) != 1 {
		return identity.ForbiddenError{}
	}
	directory, credential, policy, err := originalOrganizationSessionAdmission(p.config, c.original, c.spec.Binding)
	if err != nil {
		return identity.ForbiddenError{}
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if err := requireActorSessionFactor(ctx, w, p, c.original, c.spec.Binding.UserID); err != nil {
		return err
	}
	// This operation never updates a session. Retain the native session/family
	// SHARE fences before taking any organization or membership locks.
	if err := sessionpg.RequireCSRF(ctx, w, p.config.Session, c.original, *p.teamSelectionCSRF, p.config.ActiveTeam.CSRFKey); err != nil {
		return err
	}
	vector, err := original.Authority.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	if vector.Organization.Present {
		if err := p.repository.RequireOrganizationSession(ctx, w, p, c.original); err != nil {
			return err
		}
	}
	if c.activeTeam.selection.TeamID != "" {
		if err := p.repository.RequireActiveTeamSelection(ctx, w, p, command, c.activeTeam.authority); err != nil {
			return err
		}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if _, err := c.original.Lifetime(now); err != nil || !now.Before(c.until) || c.until.After(now.Add(20*time.Second)) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *Contributor) applyActiveTeamSelection(ctx context.Context, w kernel.Work, c nativeCommand, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireActiveTeamSelectionSource(ctx, w, c, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return p.teamSelection.Apply(ctx, w, p, command)
}

func (p *Contributor) checkActiveTeamSelection(ctx context.Context, w kernel.Work, c nativeCommand, command identity.Command) error {
	if err := p.requireActiveTeamSelectionSource(ctx, w, c, command); err != nil {
		return err
	}
	return p.teamSelection.Check(ctx, w, p, command)
}
