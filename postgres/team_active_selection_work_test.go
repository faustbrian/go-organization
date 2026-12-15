package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

func nativeActiveTeamFixture(t *testing.T, clear bool) (*Contributor, identity.FeatureCommandSpec, time.Time) {
	t.Helper()
	fields, err := activeTeamSelectionAuthorityFields(activeTeamSelectionAuthoritySnapshot())
	if err != nil {
		t.Fatal(err)
	}
	if clear {
		fields = nil
	}
	spec, _ := activeTeamAuthorityFieldSpec(t, clear, fields)
	transition, until, before, err := sessionpg.TeamSelectionFromFields(spec.Binding, spec.Fields)
	if err != nil {
		t.Fatal(err)
	}
	intent, _ := transition.Bindings()
	original, _ := intent.Source.Bindings()
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: original.Audience, AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	kernelKeys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: original.TenantID}, original.UserID)
	if err != nil {
		t.Fatal(err)
	}
	sessionKeys, err := sessionpg.SessionAuthorityKeys(original.TenantID, original.UserID, original.FamilyID, original.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := (authority.AuthorityScope{TenantID: authorization.TenantID(original.TenantID), PolicyNamespace: profile.PolicyNamespace, SubjectID: authorization.SubjectID(original.UserID)}).Key()
	if err != nil {
		t.Fatal(err)
	}
	bind := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	original.Authority, err = session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{
		Global: bind(kernelKeys.Global), Tenant: bind(kernelKeys.Tenant), User: bind(kernelKeys.User), Identifier: bind(kernelKeys.Identifier), Credential: bind(kernelKeys.Credential),
		SessionFamily: bind(sessionKeys.Family), Session: bind(sessionKeys.Session), Authorization: bind(policyKey),
	})
	if err != nil {
		t.Fatal(err)
	}
	csrfKey, err := session.NewCSRFKey(5, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrfState, err := csrfToken.Digest(csrfKey, session.CSRFBinding{TenantID: original.TenantID, SessionID: original.SessionID, SessionVersion: original.Version})
	if err != nil {
		t.Fatal(err)
	}
	source, err := session.NewSessionWithCSRF(original, csrfState)
	if err != nil {
		t.Fatal(err)
	}
	transition, err = session.NewTeamSelectionCommand(spec.Binding, source, intent.Selection)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields, err = sessionpg.TeamSelectionFields(transition, until, before)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields = append(spec.Fields, fields...)
	config := sessionpg.Config{Schema: "sessions", MaximumDuration: time.Second}
	effect, err := sessionpg.NewTeamSelectionEffect(config)
	if err != nil {
		t.Fatal(err)
	}
	return &Contributor{config: ContributorConfig{Profile: profile, Session: config, ActiveTeam: &ActiveTeamConfig{CSRFKey: csrfKey}}, teamSelection: effect, teamSelectionCSRF: &csrfToken}, spec, until
}

func TestNativeActiveTeamSelectionRetainsOriginalSessionDeadlineAndMembership(t *testing.T) {
	for _, clear := range []bool{false, true} {
		participant, spec, until := nativeActiveTeamFixture(t, clear)
		decoded, err := participant.decodeActiveTeamSelection(spec)
		if err != nil || decoded.activeTeam == nil || decoded.until != until || decoded.activeTeam.expectedVersion != 7 {
			t.Fatal("original selection or deadline changed", err)
		}
		intent, _ := decoded.activeTeam.transition.Bindings()
		if intent.Source != decoded.original || decoded.activeTeam.selection != intent.Selection {
			t.Fatal("decoded selection replaced original session")
		}
		if clear {
			if decoded.activeTeam.authority != (ActiveTeamSelection{}) || decoded.activeTeam.selection.TeamID != "" {
				t.Fatal("explicit clear acquired membership authority")
			}
		} else if !validActiveTeamSelectionAuthority(decoded.activeTeam.authority) {
			t.Fatal("selected team lost exact original membership authority")
		}
	}
}

func TestNativeActiveTeamSelectionPlanUsesPreferenceRevision(t *testing.T) {
	participant, spec, _ := nativeActiveTeamFixture(t, false)
	decoded, err := participant.decodeActiveTeamSelection(spec)
	if err != nil {
		t.Fatal(err)
	}
	plan := kernel.CommandPlan{
		Feature: &kernel.FeatureRegistration{Contributor: participant.Descriptor(), Operation: session.TeamSelectionOperation()}, SubjectType: "session",
		Lifecycle: &kernel.LifecyclePlan{EventType: activeTeamSelectionEvent, BeforeVersion: 7, AfterVersion: 8},
		Audits:    []kernel.AuditPlan{{EventType: string(organization.TeamActiveSet), RetentionClass: "protected", Required: true, SchemaVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1}},
	}
	if err := participant.validateActiveTeamSelectionPlan(decoded, plan); err != nil {
		t.Fatal("preference revision plan required protected counters or session rotation", err)
	}
	plan.CommandCounters = &kernel.CommandCounterPlan{}
	if err := participant.validateActiveTeamSelectionPlan(decoded, plan); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("protected counters replaced the selected safe-rate profile", err)
	}
	plan.CommandCounters = nil
	plan.Audits[0].Required = false
	if err := participant.validateActiveTeamSelectionPlan(decoded, plan); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("optional audit replaced required protected effect", err)
	}
	plan.Audits[0].Required = true
	original, _ := decoded.original.Bindings()
	plan.Lifecycle.BeforeVersion, plan.Lifecycle.AfterVersion = original.Version, original.Version+1
	if err := participant.validateActiveTeamSelectionPlan(decoded, plan); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("session generation substituted for preference revision", err)
	}
}

func TestNativeActiveTeamSelectionRequiresBrowserCustodyAndLiveWork(t *testing.T) {
	participant, spec, _ := nativeActiveTeamFixture(t, true)
	decoded, err := participant.decodeActiveTeamSelection(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := participant.requireActiveTeamSelectionSource(t.Context(), kernel.Work{}, decoded, identity.Command{}); err == nil {
		t.Fatal("detached original observation became execution authority")
	}
	participant.teamSelectionCSRF = nil
	if err := participant.requireActiveTeamSelectionSource(t.Context(), kernel.Work{}, decoded, identity.Command{}); err == nil {
		t.Fatal("missing original synchronizer admitted execution")
	}
	participant.config.ActiveTeam = nil
	if _, err := participant.decodeActiveTeamSelection(spec); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("unconfigured contributor admitted selection", err)
	}
}

func TestNativeActiveTeamSelectionRejectsTokenlessOriginalProfile(t *testing.T) {
	participant, spec, until := nativeActiveTeamFixture(t, true)
	transition, _, before, err := sessionpg.TeamSelectionFromFields(spec.Binding, spec.Fields)
	if err != nil {
		t.Fatal(err)
	}
	intent, _ := transition.Bindings()
	original, _ := intent.Source.Bindings()
	tokenless, err := session.NewSession(original)
	if err != nil {
		t.Fatal(err)
	}
	transition, err = session.NewTeamSelectionCommand(spec.Binding, tokenless, intent.Selection)
	if err != nil {
		t.Fatal(err)
	}
	spec.Fields, err = sessionpg.TeamSelectionFields(transition, until, before)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := participant.decodeActiveTeamSelection(spec); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("tokenless bearer profile entered the browser-only operation", err)
	}
}
