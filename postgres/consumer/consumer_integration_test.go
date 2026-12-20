//go:build integration

package consumer_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Only these explicit provider seams are controlled. Capability issuance,
// encrypted queue custody, worker transitions and HIBP parsing remain native.
type registrationMailbox struct {
	mu   sync.Mutex
	body string
}

func (m *registrationMailbox) Send(ctx context.Context, a delivery.Attempt) (delivery.DeliveryResult, error) {
	if ctx == nil || ctx.Err() != nil || a.Validate() != nil || a.TenantID != baselineTenant || len(a.Body) > 4096 {
		return delivery.DeliveryResult{}, delivery.ErrInvalidInput
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.body != "" {
		return delivery.DeliveryResult{}, delivery.ErrUnavailable
	}
	m.body = strings.Clone(a.Body)
	return delivery.DeliveryResult{State: delivery.StateAccepted, ObservedAt: time.Now().UTC()}, nil
}

type hibpTransport struct{}

func (hibpTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Context().Err() != nil {
		return nil, r.Context().Err()
	}
	if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.URL.Host != "api.pwnedpasswords.com" || !strings.HasPrefix(r.URL.Path, "/range/") || len(r.URL.Path) != 12 {
		return nil, io.ErrUnexpectedEOF
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/plain"}}, Body: io.NopCloser(strings.NewReader(strings.Repeat("0", 35) + ":0\r\n")), Request: r}, nil
}

// dropFixtureDatabase removes a fixture database and attempts to drop the
// cluster-wide go-audit roles its migrations create. It opens its own
// connection with a fresh timeout, so a failed test's expired context or broken
// connection cannot stop it. FORCE terminates sessions the test left behind,
// such as a pool whose shutdown timed out; without it the drop fails, the roles
// stay referenced and every later fixture refuses to start. The role drops are
// attempted even when the database drop fails. The fixture refuses to start
// while any of these roles exists, so a role found here was created by this
// fixture only while no other fixture runs on the cluster at the same time.
// A go test -timeout alarm or SIGINT ends the process and skips this cleanup.
func dropFixtureDatabase(t testing.TB, dsn, quoted, owner string) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	admin, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Error(owner+" database cleanup could not connect", e)
		return
	}
	defer func() { _ = admin.Close(context.Background()) }()
	if _, e := admin.Exec(ctx, "DROP DATABASE IF EXISTS "+quoted+" WITH (FORCE)"); e != nil {
		t.Error(owner+" database cleanup failed", e)
	}
	for _, role := range []string{"audit_writer", "audit_reader", "audit_retention"} {
		if _, e := admin.Exec(ctx, "DROP ROLE IF EXISTS "+pgx.Identifier{role}.Sanitize()); e != nil {
			t.Error(owner+" audit role cleanup failed", e)
		}
	}
}

// loopbackOnly reports whether every host pgx may try is the loopback fixture
// on the configured port. pgx adds same-host fallbacks for some sslmodes, so
// fallbacks are allowed only when they keep that host and port.
func loopbackOnly(c *pgx.ConnConfig) bool {
	if c.Host != "127.0.0.1" {
		return false
	}
	for _, fallback := range c.Fallbacks {
		if fallback.Host != "127.0.0.1" || fallback.Port != c.Port {
			return false
		}
	}
	return true
}

func consumerDatabase(t *testing.T) (context.Context, *database.Pool, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("GOLIB_ORGANIZATION_TEST_POSTGRES_DSN")
	parsed, e := pgx.ParseConfig(dsn)
	if dsn == "" || e != nil || !loopbackOnly(parsed) {
		t.Fatal("explicit task-owned loopback PostgreSQL fixture required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	admin, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Fatal("isolated primary unavailable")
	}
	var existing int
	if e = admin.QueryRow(ctx, `SELECT count(*) FROM pg_roles WHERE rolname IN ('audit_writer','audit_reader','audit_retention')`).Scan(&existing); e != nil || existing != 0 {
		_ = admin.Close(ctx)
		t.Fatal("consumer fixture requires absent native audit roles")
	}
	id, e := identity.NewSubjectID()
	if e != nil {
		t.Fatal(e)
	}
	name := "organization_consumer_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	_, e = admin.Exec(ctx, "CREATE DATABASE "+quoted)
	_ = admin.Close(ctx)
	if e != nil {
		t.Fatal("consumer database creation failed")
	}
	t.Cleanup(func() { dropFixtureDatabase(t, dsn, quoted, "consumer") })
	parsed.Database = name
	parsed.RuntimeParams["search_path"] = "public"
	db := stdlib.OpenDB(*parsed)
	t.Cleanup(func() { _ = db.Close() })
	pool, e := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Database = name
		c.ConnConfig.RuntimeParams["search_path"] = "public"
		return nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if pool.Close(cleanup) != nil {
			t.Error("consumer pool cleanup failed")
		}
	})
	return ctx, pool, db
}

func TestOrganizationGenuinePasswordConsumer(t *testing.T) {
	exerciseGenuinePasswordConsumer(t, "existing")
}

func TestOrganizationGenuineInvitationCancellationConsumer(t *testing.T) {
	exerciseGenuinePasswordConsumer(t, "cancel")
}

func TestOrganizationGenuineInvitationMineConsumer(t *testing.T) {
	exerciseGenuinePasswordConsumer(t, "mine")
}

func TestOrganizationGenuineInvitationRejectionConsumer(t *testing.T) {
	exerciseGenuinePasswordConsumer(t, "reject")
}

func TestOrganizationGenuineInvitationExpiryConsumer(t *testing.T) {
	exerciseGenuinePasswordConsumer(t, "expire")
}

func TestOrganizationGenuineInvitationResendConsumer(t *testing.T) {
	exerciseGenuinePasswordConsumer(t, "resend")
}

func TestOrganizationGenuineMemberRoleUpdateConsumer(t *testing.T) {
	exerciseGenuinePasswordConsumer(t, "member-role")
}

func exerciseGenuinePasswordConsumer(t *testing.T, invitationProfile string) {
	ctx, pool, db := consumerDatabase(t)
	keyNames := []string{"fingerprint", "request", "counter", "risk-evidence", "risk-seal", "preauth-cookie", "session-token", "session-csrf", "http-device", "delivery-envelope", "dummy-password", "capability-binding", "capability-signing", "signin-proof", "migration", "counter-replay", "http-rate", "otp-lockout", "otp-wrap", "otp-attempt", "otp-code", "otp-intent", "identifier", "delivery-digest", "delivery-namespace", "password-flow", "signup-binding", "signup-intent", "verification-scope", "capability-replay", "capability-envelope", "counter-envelope", "verification-http"}
	keys := make(map[string][32]byte, len(keyNames))
	for _, name := range keyNames {
		var k [32]byte
		if _, e := rand.Read(k[:]); e != nil {
			t.Fatal("fixture entropy unavailable")
		}
		keys[name] = k
	}
	t.Cleanup(func() { clear(keys) })
	material := func(name string) []byte { k := keys[name]; return append([]byte(nil), k[:]...) }
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	origin := "https://" + server.Listener.Addr().String()
	mailbox := &registrationMailbox{}
	t.Cleanup(func() { mailbox.mu.Lock(); mailbox.body = ""; mailbox.mu.Unlock() })
	graph, e := fixtureGraph(ctx, origin, keys, pool, mailbox, hibpTransport{})
	if e != nil {
		var invalid identity.InvalidInputError
		if errors.As(e, &invalid) && len(invalid.Field) <= 128 && strings.IndexFunc(invalid.Field, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '.') }) < 0 {
			t.Fatal("public native identity graph rejected configuration field", invalid.Field)
		}
		t.Fatal("public native identity graph rejected", e)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if graph.close(cleanup) != nil {
			t.Error("identity graph cleanup failed")
		}
	})
	modules := []reference.ModuleID{"identity/postgres", "identity/risk/postgres", "identity/otp/postgres", "identity/session/postgres", "identity/delivery/postgres", "authorization/postgres", "audit/postgres", "outbox/postgres", "outbox/postgres/identity", "rate-limit/postgres", "identity/password/postgres", "identity/mfa/postgres", "capability/postgres/identity"}
	plan, e := graph.stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: modules})
	if e != nil {
		t.Fatal("public migration plan failed", e)
	}
	install, e := identity.NewIdempotencyKey([]byte("organization-real-consumer-install"))
	if e != nil {
		t.Fatal(e)
	}
	applied, e := graph.stores.ReferenceMigrationApply(ctx, reference.ReferenceMigrationApplyRequest{CommandID: "organization_real_consumer_install", Plan: plan.Plan, IdempotencyKey: install})
	if e != nil || applied.Result.State() != reference.MigrationApplied {
		t.Fatalf("public native migration application failed: state=%v error=%T cause=%T deadline=%t canceled=%t receipts=%d", applied.Result.State(), e, errors.Unwrap(e), errors.Is(e, context.DeadlineExceeded), errors.Is(e, context.Canceled), len(applied.Result.Receipts()))
	}
	// These existing public standalone allocations add common preparation and
	// lockout custody without selecting password-change or other feature APIs.
	kernelSteps, e := (kernel.CounterPreparationMigrationSource{Base: graph.stores.MigrationSource(), Version: 1700}).Load(ctx)
	if e != nil {
		t.Fatal(e)
	}
	riskBase := riskpg.CounterMigrationSource{Base: riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: "risk_store", Version: 1}, Version: 2}, Version: 3}, Version: 4}
	riskSteps, e := (riskpg.LockoutMigrationSource{Base: riskBase, Version: 5}).Load(ctx)
	if e != nil {
		t.Fatal(e)
	}
	orgSteps, e := (organizationpg.MigrationSource{Version: 7000}).Load(ctx)
	if e != nil {
		t.Fatal(e)
	}
	for _, extension := range []struct {
		namespace string
		steps     []migrations.Migration
	}{{"identity_password_change_kernel", kernelSteps[len(kernelSteps)-1:]}, {"identity_risk_lockouts", riskSteps[len(riskSteps)-1:]}, {"organization", orgSteps}} {
		backend, e := migrationpg.New(db)
		if e != nil {
			t.Fatal(e)
		}
		backend, e = backend.ForNamespace(extension.namespace)
		if e != nil {
			t.Fatal(e)
		}
		runner, e := migrations.NewRunner(migrationList(extension.steps), backend)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = runner.Up(ctx); e != nil {
			t.Fatal("public common/organization migrations failed", e)
		}
	}
	if e = graph.features.Initialize(ctx); e != nil {
		t.Fatal("native initialization failed", e)
	}
	server.Config.Handler = graph.server.Handler()
	server.StartTLS()
	lookup, e := session.NewDigestKey(11, material("session-token"))
	if e != nil {
		t.Fatal(e)
	}
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "local-baseline", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	sessions, e := sessionpg.NewSessionService(pool, sessionpg.SessionServiceConfig{Repository: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: profile, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: profile.Audience, Clock: clock.System{}, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}}})
	if e != nil {
		t.Fatal(e)
	}
	registrations := 0
	var bearerSignin *passwordpg.SigninService
	if invitationProfile == "active-organization" {
		repository, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		sessions, e = sessionpg.NewSelectedSessionService(pool, sessionpg.SelectedSessionServiceConfig{Repository: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile}, OrganizationPassword: &sessionpg.OrganizationPasswordSessionAdmission{Profile: profile, Authority: repository}}, Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: profile.Audience, Clock: clock.System{}, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}}})
		if e != nil {
			t.Fatal(e)
		}
		bearerSignin = selectionSigninService(t, ctx, pool, graph, material)
	}
	register := func() (organization.Authentication, identity.UserID, func() organization.Authentication, func(*passwordpg.ReauthenticationService, organization.Authentication, ...organization.Operation) auth.ReauthenticationProof) {
		t.Helper()
		registrations++
		registration := registrations
		client := server.Client()
		client.Timeout = 6 * time.Second
		client.Jar, _ = cookiejar.New(nil)
		call := func(path string, body any, idempotency string) (int, []byte, []*http.Cookie) {
			t.Helper()
			wire, e := json.Marshal(body)
			if e != nil {
				t.Fatal(e)
			}
			r, e := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(wire))
			if e != nil {
				t.Fatal(e)
			}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", origin)
			if idempotency != "" {
				r.Header.Set("Idempotency-Key", idempotency)
			}
			response, e := client.Do(r)
			if e != nil {
				t.Fatal("native identity HTTPS unavailable")
			}
			payload, e := io.ReadAll(io.LimitReader(response.Body, 16385))
			closed := response.Body.Close()
			if e != nil || closed != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
				t.Fatal("native identity response boundary failed")
			}
			return response.StatusCode, payload, response.Cookies()
		}
		preauth := func(method string) sessionhttp.PreAuthResponse {
			t.Helper()
			status, body, _ := call("/v1/session/preauth-issue", map[string]string{"method": method}, "")
			var out sessionhttp.PreAuthResponse
			if status != 200 || json.Unmarshal(body, &out) != nil || !out.Issued {
				t.Fatal("actual preauth rejected", status)
			}
			return out
		}
		var random [32]byte
		if _, e := rand.Read(random[:]); e != nil {
			t.Fatal(e)
		}
		address := "organization-" + hex.EncodeToString(random[:8]) + "@example.invalid"
		candidate := hex.EncodeToString(random[:])
		clear(random[:])
		flow := preauth("signup")
		status, body, cookies := call("/v1/password/signup", map[string]any{"flowID": string(flow.FlowID), "email": address, "password": candidate, "callbackURL": origin + "/confirm"}, "organization-signup-"+string(flow.FlowID))
		var signup passwordhttp.SignupResponse
		if status != 200 || json.Unmarshal(body, &signup) != nil || !signup.VerificationRequired || signup.CommitOutcome != "committed" || len(cookies) != 0 {
			t.Fatal("actual signup did not commit verification-only", status)
		}
		if _, e := graph.workers.ProcessDeliveryOne(ctx, 0); e != nil {
			t.Fatal("actual verification delivery failed", e)
		}
		mailbox.mu.Lock()
		link := mailbox.body
		mailbox.body = ""
		mailbox.mu.Unlock()
		parsed, e := url.Parse(link)
		if e != nil || parsed.Query().Get("token") == "" {
			t.Fatal("actual capability not captured")
		}
		status, body, cookies = call("/v1/email/verification-confirm", map[string]string{"token": parsed.Query().Get("token"), "callback": origin + "/confirm", "commandID": string(commandID(t))}, "")
		var confirmed emailhttp.ConfirmationResponse
		if status != 200 || json.Unmarshal(body, &confirmed) != nil || !confirmed.Confirmed || confirmed.CommitOutcome != "committed" || len(cookies) != 0 {
			t.Fatal("actual confirmation failed or issued session", status)
		}
		signin := func() (organization.Authentication, identity.UserID) {
			if bearerSignin != nil {
				return genuineSelectionSignin(t, ctx, pool, graph.signin, bearerSignin, address, candidate)
			}
			flow = preauth("password")
			started := time.Now()
			status, body, cookies = call("/v1/password/signin", map[string]any{"flowID": string(flow.FlowID), "identifier": address, "password": candidate, "callbackURL": origin + "/confirm"}, "")
			var signed passwordhttp.SigninResponse
			decoded := json.Unmarshal(body, &signed) == nil
			if status != 200 || !decoded || !signed.SignedIn || signed.CommitOutcome != "committed" || len(cookies) != 1 {
				outcome := signed.CommitOutcome
				switch outcome {
				case "none", "unknown", "committed", "not_committed", "conflict", "in_progress":
				default:
					outcome = "unrecognized"
				}
				code := signed.Error
				switch code {
				case "", "unavailable", "rate_limiter_unavailable", "denied", "conflict", "in_progress", "rate_limited":
				default:
					code = "unrecognized"
				}
				t.Fatalf("actual password signin failed: registration=%d elapsed=%s status=%d decoded=%t signed_in=%t outcome=%q error=%q command=%t recovery=%t session=%t cookies=%d", registration, time.Since(started), status, decoded, signed.SignedIn, outcome, code, signed.CommandID != "", signed.Recovery != nil, signed.SessionID != "", len(cookies))
			}
			token, e := session.ParseToken(cookies[0].Value)
			if e != nil {
				t.Fatal("issued session token rejected")
			}
			credential, e := session.NewCredential(session.CredentialBearer, token)
			if e != nil {
				t.Fatal(e)
			}
			observed, e := sessions.Get(ctx, session.GetRequest{TenantID: baselineTenant, Credential: credential})
			if e != nil || observed.ValidateAt(time.Now()) != nil {
				t.Fatal("real primary SessionService rejected issued session", e)
			}
			bindings, e := observed.Session.Bindings()
			if e != nil {
				t.Fatal(e)
			}
			return organization.Authentication{TenantID: baselineTenant, Bearer: bearerauth.NewBearerCredential(cookies[0].Value)}, bindings.UserID
		}
		first, user := signin()
		return first, user, func() organization.Authentication {
				next, nextUser := signin()
				if nextUser != user {
					t.Fatal("fresh genuine signin changed original user")
				}
				return next
			}, func(source *passwordpg.ReauthenticationService, a organization.Authentication, op ...organization.Operation) auth.ReauthenticationProof {
				return issueTransferProof(t, ctx, source, a, user, 9, candidate, op...)
			}
	}
	owner, ownerID, signinOwner, ownerProof := register()
	member, memberID, signinRecipient, _ := register()
	if invitationProfile == "active-organization" {
		exerciseGenuineActiveOrganization(t, ctx, pool, db, sessions, profile, lookup, owner, member, memberID, keys, material, signinRecipient)
		return
	}
	if invitationProfile == "team-role-binding-operation-outcomes" || invitationProfile == "team-role-binding-operation-authority" {
		logout, err := graph.features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		exerciseGenuineTeamRoleBindings(t, ctx, pool, db, sessions, profile, lookup, owner, member, ownerID, memberID, keys, material, signinOwner, logout, invitationProfile == "team-role-binding-operation-authority")
		return
	}
	if invitationProfile == "direct-role-binding-operation-outcomes" || invitationProfile == "direct-role-binding-operation-authority" {
		logout, err := graph.features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		exerciseGenuineDirectRoleBindings(t, ctx, pool, db, sessions, profile, lookup, owner, member, ownerID, memberID, keys, material, signinOwner, logout, invitationProfile == "direct-role-binding-operation-authority")
		return
	}
	if invitationProfile == "dynamic-role-operation-outcomes" || invitationProfile == "dynamic-role-operation-authority" {
		logout, err := graph.features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		exerciseGenuineDynamicRoleOperations(t, ctx, pool, db, sessions, profile, lookup, owner, member, ownerID, memberID, keys, material, signinOwner, logout, invitationProfile == "dynamic-role-operation-authority")
		return
	}
	if invitationProfile == "team-lifecycle-operation" {
		logout, err := graph.features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		exerciseGenuineTeamLifecycleOperations(t, ctx, pool, db, sessions, profile, lookup, owner, member, ownerID, memberID, keys, material, signinOwner, logout)
		return
	}
	if invitationProfile == "team-member-operation" {
		logout, err := graph.features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		exerciseGenuineTeamMembership(t, ctx, pool, db, sessions, profile, lookup, owner, member, ownerID, memberID, keys, material, signinOwner, logout)
		return
	}
	if invitationProfile == "team-create-operation" {
		logout, err := graph.features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		exerciseGenuineCreateTeams(t, ctx, pool, db, sessions, profile, lookup, owner, member, ownerID, memberID, keys, material, signinOwner, logout)
		return
	}
	if invitationProfile == "owner-transfer-operation" {
		policy, err := fixtureAuthorization()
		if err != nil {
			t.Fatal(err)
		}
		proofSource, primary, _ := transferProofSource(t, ctx, pool, db, sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, profile, lookup, policy, 9, []string{baselineTenant}, keys["fingerprint"])
		fresh := func(selected *database.Pool) *organizationpg.Service {
			return consumerOrganizationService(t, selected, sessions, profile, lookup, keys, material, primary)
		}
		logout, err := graph.features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		exerciseGenuineOwnerTransferOperation(t, ctx, pool, db, owner, member, ownerID, memberID, keys, material, fresh, signinOwner, func(a organization.Authentication) auth.ReauthenticationProof { return ownerProof(proofSource, a) }, logout)
		return
	}
	var resendAdministrator invitationResendAdministrator
	if invitationProfile == "resend" || invitationProfile == "resend-operation" || invitationProfile == "cancel-operation" || invitationProfile == "expire-operation" || strings.HasPrefix(invitationProfile, "reject-operation") {
		resendAdministrator.authentication, resendAdministrator.id, resendAdministrator.signin, _ = register()
	}
	if ownerID == memberID {
		t.Fatal("real registrations did not create distinct users")
	}
	if invitationProfile == "lifecycle" || invitationProfile == "lifecycle-operation" {
		recipient, recipientID, signinRecipient, _ := register()
		policy, e := fixtureAuthorization()
		if e != nil {
			t.Fatal(e)
		}
		source, primary, _ := transferProofSource(t, ctx, pool, db, sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, profile, lookup, policy, 9, []string{baselineTenant}, keys["fingerprint"], true)
		archive, restore := lifecyclePrimaries(t, source)
		roles := customRoleConfig()
		roles.TeamBindingsVersion = 1
		freshPool := func(selected *database.Pool) *organizationpg.Service {
			return consumerOrganizationServiceWithRoles(t, selected, sessions, profile, lookup, keys, material, roles, primary, archive, restore)
		}
		fresh := func() *organizationpg.Service { return freshPool(pool) }
		lifecycle := &lifecycleConsumer{newService: fresh, newServicePool: freshPool, member: member, memberID: memberID, proof: func(a organization.Authentication, op organization.Operation) auth.ReauthenticationProof {
			return ownerProof(source, a, op)
		}}
		exerciseGenuineInvitations(t, ctx, pool, db, fresh(), sessions, profile, lookup, owner, recipient, ownerID, recipientID, origin, keys, material, signinRecipient, signinOwner, invitationProfile, lifecycle, nil)
		return
	}
	if invitationProfile == "team-role" {
		roles := customRoleConfig()
		roles.TeamBindingsVersion = 1
		fresh := func() *organizationpg.Service {
			return consumerOrganizationServiceWithRoles(t, pool, sessions, profile, lookup, keys, material, roles)
		}
		exerciseGenuineTeamDynamicRoles(t, ctx, db, fresh(), owner, member, signinOwner(), memberID, fresh)
		return
	}
	if invitationProfile == "domain-evidence" {
		observer := new(nativeDomainObserver)
		source, err := organizationpg.NewDomainEvidenceSource(observer, keys["fingerprint"])
		if err != nil {
			t.Fatal(err)
		}
		service := consumerOrganizationServiceProfile(t, pool, sessions, profile, lookup, keys, material, customRoleConfig(), source)
		exerciseGenuineDomainEvidence(t, ctx, db, service, owner, member, signinOwner(), memberID, observer)
		return
	}
	service := consumerOrganizationService(t, pool, sessions, profile, lookup, keys, material)
	if invitationProfile == "self-leave-operation" {
		logout, err := graph.features.Sessions()
		if err != nil {
			t.Fatal("genuine self-leave session owner unavailable", err)
		}
		exerciseGenuineSelfLeaveOperation(t, ctx, db, service, owner, member, memberID, keys, material, func() *organizationpg.Service {
			return consumerOrganizationService(t, pool, sessions, profile, lookup, keys, material)
		}, signinRecipient, logout)
		return
	}
	if invitationProfile == "slug-available" {
		logout, err := graph.features.Sessions()
		if err != nil {
			t.Fatal("genuine session owner unavailable", err)
		}
		exerciseGenuineSlugAvailability(t, ctx, service, owner, member, logout)
		return
	}
	if strings.HasPrefix(invitationProfile, "direct-") {
		exerciseGenuineDirectOperations(t, ctx, pool, db, service, owner, member, ownerID, memberID, keys, material, invitationProfile, func(p *database.Pool) *organizationpg.Service {
			return consumerOrganizationService(t, p, sessions, profile, lookup, keys, material)
		})
		return
	}
	if invitationProfile == "dynamic-role" {
		exerciseGenuineDynamicRoles(t, ctx, db, service, owner, member, signinOwner(), memberID, func() *organizationpg.Service {
			return consumerOrganizationService(t, pool, sessions, profile, lookup, keys, material)
		})
		return
	}
	id, e := identity.NewSubjectID()
	if e != nil {
		t.Fatal(e)
	}
	orgID := organization.ID(id)
	p, e := service.PrepareCreate(ctx, organization.CreateRequest{Authentication: owner, CommandID: commandID(t), ID: orgID, Slug: "genuine", Name: "Genuine consumer", CorrelationID: "genuine-create"}, "127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	if r, e := service.Execute(ctx, p); e != nil || r.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real session organization create failed", e)
	}
	read := organization.ReadRequest{Authentication: owner, OrganizationID: orgID, CorrelationID: "genuine-read"}
	if v, e := service.Get(ctx, read); e != nil || v.Actor.UserID != ownerID || v.Actor.Role != organization.RoleOwner {
		t.Fatal("real creator grant unavailable", e)
	}
	read.Authentication = member
	if _, e := service.Get(ctx, read); !errors.Is(e, organization.ErrForbidden) {
		t.Fatal("genuine nonmember gained scoped access", e)
	}
	p, e = service.PrepareAddMember(ctx, organization.MemberRequest{Authentication: owner, CommandID: commandID(t), OrganizationID: orgID, UserID: memberID, Role: organization.RoleMember, OrganizationVersion: 1, CorrelationID: "genuine-add"}, "127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	if r, e := service.Execute(ctx, p); e != nil || r.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine target admission failed", e)
	}
	read.Limit = 10
	listed, e := service.ListMembers(ctx, read)
	if e != nil || len(listed.Members) != 2 {
		t.Fatal("genuine admitted member list failed", e)
	}
	users := map[identity.UserID]bool{}
	for _, m := range listed.Members {
		users[m.UserID] = m.Active && m.OrganizationID == orgID && m.TenantID == baselineTenant
	}
	if !users[ownerID] || !users[memberID] {
		t.Fatal("real member listing did not preserve exact user/organization scope")
	}
	p, e = service.PrepareRemoveMember(ctx, organization.MemberRequest{Authentication: owner, CommandID: commandID(t), OrganizationID: orgID, UserID: memberID, OrganizationVersion: 2, MemberVersion: 1, CorrelationID: "genuine-remove"}, "127.0.0.1")
	if e != nil {
		t.Fatal(e)
	}
	if r, e := service.Execute(ctx, p); e != nil || r.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine member removal failed", e)
	}
	read.Limit = 0
	if _, e := service.Get(ctx, read); !errors.Is(e, organization.ErrForbidden) {
		t.Fatal("removed genuine actor retained access", e)
	}
	read.Limit = 10
	if _, e := service.ListMembers(ctx, read); !errors.Is(e, organization.ErrForbidden) {
		t.Fatal("removed genuine actor retained member-list access", e)
	}
	recoveryOwner := owner
	trackOwnerSignin := func() organization.Authentication { recoveryOwner = signinOwner(); return recoveryOwner }
	if invitationProfile == "domain" {
		exerciseGenuineDomainClaims(t, ctx, db, service, owner, member, trackOwnerSignin(), memberID)
		return
	}
	if invitationProfile == "member-role" {
		exerciseGenuineMemberRoleUpdate(t, ctx, pool, service, sessions, owner, member, ownerID, memberID, signinRecipient, trackOwnerSignin, func(p *database.Pool) *organizationpg.Service {
			return consumerOrganizationService(t, p, sessions, profile, lookup, keys, material)
		})
		return
	}
	if invitationProfile != "existing" {
		var expiryLogout reference.SessionService
		if invitationProfile == "expire-operation" {
			expiryLogout, e = graph.features.Sessions()
			if e != nil {
				t.Fatal(e)
			}
		}
		exerciseGenuineInvitations(t, ctx, pool, db, service, sessions, profile, lookup, owner, member, ownerID, memberID, origin, keys, material, signinRecipient, trackOwnerSignin, invitationProfile, nil, expiryLogout, resendAdministrator)
		return
	}
	exerciseGenuineMetadata(t, ctx, service, owner, member, memberID)
	exerciseGenuineInvitations(t, ctx, pool, db, service, sessions, profile, lookup, owner, member, ownerID, memberID, origin, keys, material, signinRecipient, trackOwnerSignin, "existing", nil, nil)
	exerciseGenuineTeams(t, ctx, db, service, owner, member, recoveryOwner, memberID)
	exerciseGenuineSelfLeave(t, ctx, service, owner, member, memberID, signinRecipient)
	exerciseGenuineOrganizationList(t, ctx, service, owner, member, memberID)
	transferPolicy, e := fixtureAuthorization()
	if e != nil {
		t.Fatal(e)
	}
	proofSource, primary, _ := transferProofSource(t, ctx, pool, db, sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, profile, lookup, transferPolicy, 9, []string{baselineTenant}, keys["fingerprint"])
	transferService := consumerOrganizationService(t, pool, sessions, profile, lookup, keys, material, primary)
	exerciseGenuineOwnerTransfer(t, ctx, transferService, owner, member, recoveryOwner, memberID, ownerProof(proofSource, owner))
}

func consumerOrganizationService(t *testing.T, pool *database.Pool, sessions *session.SessionService, profile sessionpg.IdentifierAdmissionConfig, lookup session.DigestKey, keys map[string][32]byte, material func(string) []byte, selectedPrimary ...*passwordpg.ActionPrimarySource) *organizationpg.Service {
	return consumerOrganizationServiceWithRoles(t, pool, sessions, profile, lookup, keys, material, customRoleConfig(), selectedPrimary...)
}

func consumerOrganizationServiceWithRoles(t *testing.T, pool *database.Pool, sessions *session.SessionService, profile sessionpg.IdentifierAdmissionConfig, lookup session.DigestKey, keys map[string][32]byte, material func(string) []byte, roles organization.DynamicRoleConfig, selectedPrimary ...*passwordpg.ActionPrimarySource) *organizationpg.Service {
	return consumerOrganizationServiceProfile(t, pool, sessions, profile, lookup, keys, material, roles, nil, selectedPrimary...)
}

func consumerOrganizationServiceProfile(t *testing.T, pool *database.Pool, sessions *session.SessionService, profile sessionpg.IdentifierAdmissionConfig, lookup session.DigestKey, keys map[string][32]byte, material func(string) []byte, roles organization.DynamicRoleConfig, domainSource *organizationpg.DomainEvidenceSource, selectedPrimary ...*passwordpg.ActionPrimarySource) *organizationpg.Service {
	t.Helper()
	return consumerOrganizationServiceSelection(t, pool, sessions, profile, lookup, keys, material, roles, domainSource, false, selectedPrimary...)
}

func consumerOrganizationServiceSelection(t *testing.T, pool *database.Pool, sessions *session.SessionService, profile sessionpg.IdentifierAdmissionConfig, lookup session.DigestKey, keys map[string][32]byte, material func(string) []byte, roles organization.DynamicRoleConfig, domainSource *organizationpg.DomainEvidenceSource, active bool, selectedPrimary ...*passwordpg.ActionPrimarySource) *organizationpg.Service {
	t.Helper()
	repository, e := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: 2 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	teams := organization.TeamConfig{Version: 1, MaximumTeams: 100, MaximumMembers: 100, LifecycleVersion: 1}
	domains := organization.DomainConfig{Version: 1, MaximumClaims: 100}
	if active {
		teams, domains = organization.TeamConfig{}, organization.DomainConfig{}
	}
	if domainSource != nil {
		domains.EvidenceMaximumAge = time.Hour
	}
	var primary *passwordpg.ActionPrimarySource
	var proofAudience string
	var lifecycle organization.LifecycleConfig
	var archive, restore *passwordpg.ActionPrimarySource
	if len(selectedPrimary) > 0 {
		primary = selectedPrimary[0]
		proofAudience = transferAudience
	}
	if len(selectedPrimary) == 3 {
		archive, restore = selectedPrimary[1], selectedPrimary[2]
		lifecycle = organization.LifecycleConfig{Version: 1, ProofAudience: transferAudience}
	}
	participant, e := organizationpg.NewContributor(repository, organizationpg.ContributorConfig{Session: sessionpg.Config{Schema: "session_store", MaximumDuration: time.Second}, Profile: profile, LookupKeys: map[uint32]session.DigestKey{11: lookup}, PolicyID: "organization", PolicyVersion: 9, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, Teams: teams, Domains: domains, DomainEvidence: domainSource, DynamicRoles: roles, ActiveOrganization: active, OwnerTransferPrimary: primary, Lifecycle: lifecycle, ArchivePrimary: archive, RestorePrimary: restore})
	if e != nil {
		t.Fatal(e)
	}
	policy, e := baselineRiskPolicy(9, false, false)
	if e != nil {
		t.Fatal(e)
	}
	digest, e := risk.NewCounterDigestKey(1, material("counter"))
	if e != nil {
		t.Fatal(e)
	}
	evidence, e := risk.NewEvidenceKey(1, material("risk-evidence"), material("risk-seal"))
	if e != nil {
		t.Fatal(e)
	}
	counters, e := riskpg.NewRepository(riskpg.Config{Schema: "risk_store", PolicyVersion: 9, EvidenceKeys: []risk.EvidenceKey{evidence}, EnvelopeKeys: map[string][]byte{"counter": material("counter-envelope")}, CurrentEnvelopeKey: "counter", CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy, Keys: []risk.CounterDigestKey{digest}}, EnforceLockouts: true})
	if e != nil {
		t.Fatal(e)
	}
	domain, e := kernel.NewRepository(pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	audits, e := postgres.NewIdentityContributor(postgres.Config{})
	if e != nil {
		t.Fatal(e)
	}
	outbox, e := lifecyclepg.NewContributor()
	if e != nil {
		t.Fatal(e)
	}
	registry, e := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, counters, participant})
	if e != nil {
		t.Fatal(e)
	}
	authorize, e := fixtureAuthorization()
	if e != nil {
		t.Fatal(e)
	}
	coordinator, e := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: keys["fingerprint"]}, QueryPolicy: &kernel.CommandQueryPolicy{Authorization: authorize, Clock: clock.System{}, PolicyVersion: 9}})
	if e != nil {
		t.Fatal(e)
	}
	service, e := organizationpg.NewService(participant, organizationpg.ServiceConfig{Core: organization.Config{Clock: clock.System{}, MaximumDuration: 4 * time.Second, PolicyID: "organization", PolicyVersion: 9, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, Teams: teams, Domains: domains, DynamicRoles: roles, OwnerTransferAudience: proofAudience, Lifecycle: lifecycle, ValidateCanonicalID: func(ctx context.Context, id organization.ID) error {
		_, e := identity.ParseSubjectID(string(id))
		return errors.Join(ctx.Err(), e)
	}}, Sessions: sessions, Authorization: authorize, Risk: counters, Coordinator: coordinator, Registry: registry})
	if e != nil {
		t.Fatal(e)
	}
	return service
}

func TestLoopbackOnlyGuard(t *testing.T) {
	for dsn, want := range map[string]bool{
		"postgres://u:p@127.0.0.1:5432/x":                  true,
		"postgres://u:p@127.0.0.1:5432/x?sslmode=prefer":   true,
		"postgres://u:p@127.0.0.1:5432/x?sslmode=disable":  true,
		"postgres://u:p@127.0.0.1,db.example:5432/x":       false,
		"postgres://u:p@127.0.0.1:5432,127.0.0.1:5433/x":   false,
		"postgres://u:p@db.example:5432/x?sslmode=disable": false,
		"postgres://u:p@localhost:5432/x?sslmode=disable":  false,
	} {
		c, e := pgx.ParseConfig(dsn)
		if e != nil {
			t.Fatal(dsn, e)
		}
		if got := loopbackOnly(c); got != want {
			t.Error(dsn, "loopbackOnly", got, "want", want)
		}
	}
}
