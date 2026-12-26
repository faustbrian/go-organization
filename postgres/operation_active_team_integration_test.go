//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// Only application policy is selected here. Session, credential, membership,
// preference, request history and transactional effects remain native owners.
type activeTeamOperationPolicy struct{ original authorization.Service }

func (p activeTeamOperationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if c.Request.Action == authorization.Action(organization.TeamActiveSet) {
		allow := c.PolicyRevision == 9 && c.Request.Tenant == baselineTenant && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Subject.ID != "" && c.Request.Resource.ID != ""
		outcome := authorization.Deny
		if allow {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: 9}, ctx.Err()
	}
	return p.original.Decide(ctx, c)
}

func activeTeamNativeService(t *testing.T, f *activeOrganizationFixture, passwordTOTP ...bool) (*organizationpg.Service, *organizationpg.OperationService, *session.SessionService, *sessionpg.Repository) {
	t.Helper()
	for _, source := range []struct {
		namespace string
		migration migrations.Source
	}{
		{"active_team_membership", organizationpg.TeamMigrationSource{Version: 7001}},
		{"active_team_preferences", sessionpg.TeamSelectionMigrationSource{Schema: "session_store", Version: 7012}},
	} {
		backend, err := migrationpg.New(f.db)
		if err != nil {
			t.Fatal(err)
		}
		backend, err = backend.ForNamespace(source.namespace)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(source.migration, backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(f.ctx); err != nil {
			t.Fatal("public native active-team migration", err)
		}
	}
	_, c := selectionOrganizationComposition(t, f.pool, f.sessions, f.profile, f.lookup, f.keys, f.material, organization.DynamicRoleConfig{}, nil, []string{"velocity"}, false)
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := session.NewCSRFKey(12, f.material("session-csrf"))
	if err != nil {
		t.Fatal(err)
	}
	teams := organization.TeamConfig{Version: 1, MaximumTeams: 100, MaximumMembers: 100}
	mfa := len(passwordTOTP) == 1 && passwordTOTP[0]
	participant, err := organizationpg.NewContributor(repository, organizationpg.ContributorConfig{
		Session: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: f.profile, LookupKeys: map[uint32]session.DigestKey{11: f.lookup},
		PolicyID: "organization", PolicyVersion: 9, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, Teams: teams, ActiveTeam: &organizationpg.ActiveTeamConfig{CSRFKey: csrf},
		MFAPassword: mfa,
	})
	if err != nil {
		t.Fatal(err)
	}
	validation := session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: f.profile.Audience, Clock: clock.System{}, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{f.lookup}}
	var cookieSessions *session.SessionService
	if mfa {
		profile := f.profile
		cookieSessions, err = sessionpg.NewSelectedSessionService(f.pool, sessionpg.SelectedSessionServiceConfig{Repository: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, Validation: validation,
			Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile}, MFAPassword: &profile}})
	} else {
		cookieSessions, err = sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{Repository: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: f.profile, Validation: validation})
	}
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, lifecycle, c.Risk, participant})
	if err != nil {
		t.Fatal(err)
	}
	policy := activeTeamOperationPolicy{original: c.Authorization}
	query := kernel.CommandQueryPolicy{Authorization: policy, Clock: clock.System{}, PolicyVersion: 9}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: f.keys["fingerprint"]}, QueryPolicy: &query, AdmissionPolicy: &query})
	if err != nil {
		t.Fatal(err)
	}
	c.Core.Teams, c.Authorization, c.Registry, c.Coordinator, c.TeamSelectionSessions = teams, policy, registry, coordinator, cookieSessions
	c.Core.MFAPassword = mfa
	if mfa {
		// Core operations authenticate password/MFA sessions too.
		c.Sessions = cookieSessions
	}
	service, err := organizationpg.NewService(participant, c)
	if err != nil {
		t.Fatal(err)
	}
	preferences, err := sessionpg.NewRepository(f.pool, sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return service, f.operationsFromSource(t, f.pool, service, policy), cookieSessions, preferences
}

func activeTeamNativeOriginal(t *testing.T, f *activeOrganizationFixture, reader *session.SessionService, a organization.Authentication, transport session.CredentialKind) session.Session {
	t.Helper()
	token, err := session.ParseToken(a.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(transport, token)
	if err != nil {
		t.Fatal(err)
	}
	current, err := reader.Get(f.ctx, session.GetRequest{TenantID: a.TenantID, Credential: credential})
	if err != nil || current.ValidateAt(time.Now()) != nil {
		t.Fatal("actual original session admission", err)
	}
	return current.Session
}

func TestOperationActiveTeamNativeCookieSelection(t *testing.T) {
	f := newActiveOrganizationFixture(t)
	service, operations, sessions, preferences := activeTeamNativeService(t, f)
	org := f.create(t, "native-active-team")
	organizationVersion := uint64(2)
	makeTeam := func(name string) organization.ID {
		t.Helper()
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		team := organization.ID(id)
		prepared, err := service.PrepareCreateTeam(f.ctx, organization.CreateTeamRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: org, TeamID: team, OrganizationVersion: organizationVersion, Name: name, CorrelationID: name}, "127.0.0.1")
		if err != nil {
			t.Fatal("actual native team creation preparation", err)
		}
		result, err := service.Execute(f.ctx, prepared)
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("actual native team creation", err)
		}
		organizationVersion++
		prepared, err = service.PrepareAddTeamMember(f.ctx, organization.TeamMemberRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: org, TeamID: team, UserID: f.memberID, OrganizationVersion: organizationVersion, TeamVersion: 1, OrganizationMemberVersion: 1, CorrelationID: name + "-member"}, "127.0.0.1")
		if err != nil {
			t.Fatal("actual native own-team admission preparation", err)
		}
		result, err = service.Execute(f.ctx, prepared)
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("actual native own-team admission", err)
		}
		organizationVersion++
		return team
	}
	first, second := makeTeam("first-team"), makeTeam("second-team")
	original := activeTeamNativeOriginal(t, f, sessions, f.cookieMember, session.CredentialCookie)
	sibling := activeTeamNativeOriginal(t, f, sessions, f.member, session.CredentialBearer)
	originalSpec, _ := original.Bindings()
	siblingSpec, _ := sibling.Bindings()
	if originalSpec.UserID != siblingSpec.UserID || originalSpec.SessionID == siblingSpec.SessionID || f.cookieMemberCSRF == (session.CSRFToken{}) {
		t.Fatal("genuine same-user cookie and sibling sessions required")
	}
	request := organization.TeamActiveSetRequest{Authentication: organization.TeamActiveSetAuthentication{TenantID: baselineTenant, Cookie: f.cookieMember.Bearer, CSRF: f.cookieMemberCSRF}, SessionID: originalSpec.SessionID, TeamID: organization.OptionalTeamID{Present: true, Value: first}, IdempotencyKey: selectionKey(t, "native-active-team-first"), CorrelationID: "native-active-team"}
	charges := 0
	admit := func(ctx context.Context, user identity.UserID) error {
		if user != f.memberID {
			t.Fatal("safe-rate charge used an unauthenticated principal")
		}
		charges++
		return ctx.Err()
	}
	invalid := request
	unknown, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := unknown.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	invalid.Authentication.Cookie = auth.NewBearerCredential(wire)
	if out, err := operations.TeamActiveSet(f.ctx, invalid, "127.0.0.1", admit); !errors.Is(err, organization.ErrForbidden) || out != (organization.TeamActiveSetResult{}) || charges != 0 {
		t.Fatal("invalid original cookie incurred safe-rate cost or disclosed preference", err)
	}
	assertPreference := func(version uint64, team organization.ID) {
		t.Helper()
		current, err := preferences.ReadTeamSelection(f.ctx, original)
		if err != nil || current.PreferenceVersion != version || current.Selection.TeamID != string(team) {
			t.Fatal("durable native preference disagrees with command outcome", err)
		}
	}
	set := func(r organization.TeamActiveSetRequest, expected organization.OptionalTeamID) {
		t.Helper()
		before := charges
		out, err := operations.TeamActiveSet(f.ctx, r, "127.0.0.1", admit)
		if err != nil || out.Selection.SessionID != originalSpec.SessionID || out.Selection.TeamID != expected || charges != before+1 {
			t.Fatal("native keyed select/clear/current-preference replay failed", err)
		}
	}
	set(request, request.TeamID)
	assertPreference(1, first)
	set(request, request.TeamID)
	assertPreference(1, first)
	switchRequest := request
	switchRequest.IdempotencyKey, switchRequest.TeamID = selectionKey(t, "native-active-team-second"), organization.OptionalTeamID{Present: true, Value: second}
	set(switchRequest, switchRequest.TeamID)
	assertPreference(2, second)
	set(request, switchRequest.TeamID)
	assertPreference(2, second)
	clearRequest := request
	clearRequest.IdempotencyKey, clearRequest.TeamID = selectionKey(t, "native-active-team-clear"), organization.OptionalTeamID{}
	set(clearRequest, organization.OptionalTeamID{})
	assertPreference(3, "")
	set(request, organization.OptionalTeamID{})
	assertPreference(3, "")
	siblingPreference, err := preferences.ReadTeamSelection(f.ctx, sibling)
	if err != nil || siblingPreference.PreferenceVersion != 0 || siblingPreference.Selection.TeamID != "" {
		t.Fatal("exact preference leaked to genuine sibling session", err)
	}
	if after, _ := activeTeamNativeOriginal(t, f, sessions, f.cookieMember, session.CredentialCookie).Bindings(); !reflect.DeepEqual(after, originalSpec) {
		t.Fatal("preference mutation renewed session activity, authentication, lifetime or authority")
	}
	if after, _ := activeTeamNativeOriginal(t, f, sessions, f.member, session.CredentialBearer).Bindings(); !reflect.DeepEqual(after, siblingSpec) {
		t.Fatal("preference mutation changed sibling session or family")
	}
	switchRequest.IdempotencyKey = selectionKey(t, "native-active-team-before-removal")
	set(switchRequest, switchRequest.TeamID)
	assertPreference(4, second)
	removed, err := service.PrepareRemoveTeamMember(f.ctx, organization.TeamMemberRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: org, TeamID: second, UserID: f.memberID, OrganizationVersion: organizationVersion, TeamVersion: 2, OrganizationMemberVersion: 1, MembershipVersion: 1, CorrelationID: "remove-current-team-member"}, "127.0.0.1")
	if err != nil {
		t.Fatal("ordinary native membership-removal preparation", err)
	}
	if result, err := service.Execute(f.ctx, removed); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("ordinary native membership removal", err)
	}
	if out, err := operations.TeamActiveSet(f.ctx, switchRequest, "127.0.0.1", admit); !errors.Is(err, organization.ErrForbidden) || out != (organization.TeamActiveSetResult{}) {
		t.Fatal("historical success bypassed current team-membership disclosure", err)
	}
	switchRequest.IdempotencyKey = selectionKey(t, "native-active-team-denied-after-removal")
	if out, err := operations.TeamActiveSet(f.ctx, switchRequest, "127.0.0.1", admit); !errors.Is(err, organization.ErrForbidden) || out != (organization.TeamActiveSetResult{}) {
		t.Fatal("fresh selection bypassed ordinary membership removal", err)
	}
	assertPreference(4, second)
	clearRequest.IdempotencyKey = selectionKey(t, "native-active-team-clear-after-removal")
	set(clearRequest, organization.OptionalTeamID{})
	assertPreference(5, "")
}
