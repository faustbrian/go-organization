//go:build integration

package postgres_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

// installPasswordTOTPSessionRecords adds the native session record and TOTP
// factor histories this consumer fixture lacks, so its genuine cookie session
// can carry a completed password/TOTP factor.
func installPasswordTOTPSessionRecords(t *testing.T, f *activeOrganizationFixture) {
	t.Helper()
	exec := func(steps []migrations.Migration) {
		t.Helper()
		for _, step := range steps {
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("password/TOTP history", step.Name(), err)
			}
		}
	}
	for _, source := range []interface {
		Load(context.Context) ([]migrations.Migration, error)
	}{
		sessionpg.CredentialContinuationMigrationSource{Schema: "session_store", Version: 8001},
		sessionpg.MagicLinkMigrationSource{Schema: "session_store", Version: 8002},
		sessionpg.MFAMigrationSource{Schema: "session_store", Version: 8003},
		sessionpg.PasswordMFAMigrationSource{Schema: "session_store", Version: 8004},
	} {
		steps, err := source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		exec(steps)
	}
	var continuations, factors bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT to_regclass('identity_mfa.continuations') IS NOT NULL, to_regclass('identity_mfa.totp_factors') IS NOT NULL`).Scan(&continuations, &factors); err != nil {
		t.Fatal(err)
	}
	if !factors {
		steps, err := (mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 3}, Version: 4}).Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		from := migrations.Version(3)
		if continuations {
			from = 4
		}
		var selected []migrations.Migration
		for _, step := range steps {
			if step.Version() >= from {
				selected = append(selected, step)
			}
		}
		exec(selected)
	}
}

// completeCookieMemberWithTOTP gives the cookie member a confirmed TOTP factor
// and rewrites its genuine browser session as completed password/TOTP at the
// current factor generation. It returns that generation.
func completeCookieMemberWithTOTP(t *testing.T, f *activeOrganizationFixture, original session.Session) uint64 {
	t.Helper()
	return completeCookieMemberWithFactor(t, f, original, "totp")
}

// fixtureCommand claims and records one command of purpose and returns its
// bytes.
func fixtureCommand(t *testing.T, f *activeOrganizationFixture, tenant identity.TenantID, purpose string) []byte {
	t.Helper()
	id, _ := identity.NewCommandID()
	raw := totpCommandBytes(t, id)
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,decode(repeat('02',32),'hex'),1,decode('01','hex'))`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, raw, string(tenant), purpose); err != nil {
			t.Fatal(purpose, err)
		}
	}
	return raw
}

// completeCookieMemberWithFactor gives the cookie member one confirmed factor
// of method (totp, otp over its verified email, or security-key) and rewrites
// its genuine browser session as completed password/MFA with that factor at
// the current factor generation. It returns that generation.
func completeCookieMemberWithFactor(t *testing.T, f *activeOrganizationFixture, original session.Session, method string) uint64 {
	t.Helper()
	spec, _ := original.Bindings()
	tenant, user := string(spec.TenantID), string(spec.UserID)
	enrollmentVersion := uint64(1)
	switch method {
	case "totp":
		enrollment := fixtureCommand(t, f, spec.TenantID, "identity.mfa.enable")
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at) VALUES($1,$2,'BgYGBgYGBgYGBgYGBgYGBg',2,1,1,'SHA1',6,30,1,'fixture',decode('01','hex'),$3,'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',clock_timestamp())`, tenant, user, enrollment); err != nil {
			t.Fatal("confirmed TOTP fixture", err)
		}
	case "otp":
		created := fixtureCommand(t, f, spec.TenantID, "identity.mfa.enable")
		activation := fixtureCommand(t, f, spec.TenantID, "identity.mfa.otp-verify")
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.otp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,channel,identifier_id,identifier_version,verification_version,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at,activation_command_id,activation_before_version,activation_authority_before)
SELECT $1::text,$2::text,'BgYGBgYGBgYGBgYGBgYGBg',2,1,2,'email',i.identifier_id,i.version,i.verification_version,$3,'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',clock_timestamp(),$4,1,a.version
FROM identity.identifiers i JOIN identity_mfa.factor_authorities a ON a.tenant_id=i.tenant_id AND a.user_id=i.user_id
WHERE i.tenant_id=$1::text AND i.user_id=$2::text AND i.kind='email' AND i.verified AND i.verification_state=2`, tenant, user, created, activation); err != nil {
			t.Fatal("confirmed OTP fixture", err)
		}
	case "security-key":
		created := fixtureCommand(t, f, spec.TenantID, "identity.mfa.security-key-register-options")
		activation := fixtureCommand(t, f, spec.TenantID, "identity.mfa.security-key-register-verify")
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at)
SELECT $1::text,$2::text,'BgYGBgYGBgYGBgYGBgYGBg',1,version,'example.com','https://example.com',1,decode(repeat('07',32),'hex'),$3,'identity.mfa.security-key-register-options',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes'
FROM identity_mfa.factor_authorities WHERE tenant_id=$1::text AND user_id=$2::text`, tenant, user, created); err != nil {
			t.Fatal("security-key enrollment fixture", err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.security_key_factors(tenant_id,user_id,factor_id,row_version,credential_id,authority_before,activation_command_id,activation_purpose,confirmed_at)
SELECT $1::text,$2::text,'BgYGBgYGBgYGBgYGBgYGBg',2,decode('0102','hex'),version,$3,'identity.mfa.security-key-register-verify',clock_timestamp()
FROM identity_mfa.factor_authorities WHERE tenant_id=$1::text AND user_id=$2::text`, tenant, user, activation); err != nil {
			t.Fatal("confirmed security-key fixture", err)
		}
		enrollmentVersion = 2
	default:
		t.Fatal("unsupported fixture factor", method)
	}
	var generation uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=1 WHERE tenant_id=$1 AND user_id=$2 RETURNING version::text::bigint`, string(spec.TenantID), string(spec.UserID)).Scan(&generation); err != nil {
		t.Fatal("factor authority fixture", err)
	}
	key, err := mfapg.FactorAuthorityKey(spec.TenantID, spec.UserID)
	if err != nil {
		t.Fatal(err)
	}
	var wire []byte
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record::text FROM session_store.sessions WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID).Scan(&wire); err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(wire, &record); err != nil {
		t.Fatal(err)
	}
	// A bearer password record (1) or bearer-free CSRF password record (2)
	// becomes the matching password/MFA record schema of method.
	switch record["Schema"] {
	case float64(1):
		record["Schema"] = map[string]int{"totp": 11, "otp": 19, "security-key": 23}[method]
	case float64(2):
		record["Schema"] = map[string]int{"totp": 12, "otp": 20, "security-key": 24}[method]
	default:
		t.Fatal("session is not a single-factor password record", record["Schema"])
	}
	authentication := record["Authentication"].(map[string]any)
	proof := authentication["Proof"].(map[string]any)
	proof["ID"], proof["Purpose"] = "AwMDAwMDAwMDAwMDAwMDAw", session.PasswordMFAPrimaryPurpose
	record["Authority"].(map[string]any)["Factor"] = map[string]any{"Present": true, "Binding": map[string]any{"ScopeKey": key, "Version": generation}}
	record["MFA"] = map[string]any{
		"CommandID": "BAQEBAQEBAQEBAQEBAQEBA", "PrimaryCommandID": "AwMDAwMDAwMDAwMDAwMDAw", "ContinuationID": "BQUFBQUFBQUFBQUFBQUFBQ",
		"ContinuationScopeDigest": append([]int{1}, make([]int, 31)...), "Method": method, "FactorID": "BgYGBgYGBgYGBgYGBgYGBg",
		"EnrollmentVersion": enrollmentVersion, "FactorAuthorityVersion": generation, "ContinuationVersion": 1, "Remember": record["Remember"],
		"VerifiedAt": record["IssuedAt"], "ValidUntil": proof["ExpiresAt"],
	}
	completed, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE session_store.sessions SET record=$3::jsonb WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID, string(completed)); err != nil {
		t.Fatal("completed password/MFA session record", method, err)
	}
	return generation
}

// installPasswordMFAFactorHistory adds the recovery, factor-reference, OTP
// and security-key factor histories above the TOTP history, so a session can
// complete with an OTP or security-key factor.
func installPasswordMFAFactorHistory(t *testing.T, f *activeOrganizationFixture) {
	t.Helper()
	totp := mfapg.TOTPFactorMigrationSource{Base: mfapg.ContinuationMigrationSource{Base: mfapg.MigrationSource{Version: 1}, Version: 3}, Version: 4}
	source := mfapg.SecurityKeyFactorMigrationSource{Base: mfapg.SecurityKeyEnrollmentMigrationSource{Base: mfapg.OTPFactorMigrationSource{Base: mfapg.FactorReferenceMigrationSource{Base: mfapg.RecoveryMigrationSource{Base: totp, Version: 5}, Version: 6}, Version: 7}, Version: 8}, IndexVersion: 9, Version: 10}
	steps, err := source.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range steps {
		if step.Version() < 5 {
			continue
		}
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("password/MFA factor history", step.Name(), err)
		}
	}
	// The session records of OTP- and security-key-completed password
	// sessions need their own record constraints above password/TOTP.
	for _, selected := range []struct {
		source interface {
			Load(context.Context) ([]migrations.Migration, error)
		}
		from migrations.Version
	}{
		{sessionpg.MFARecoveryMigrationSource{Schema: "session_store", Version: 8005}, 8005},
		{sessionpg.MFAOTPRecordMigrationSource{Schema: "session_store", Version: 8006}, 8006},
		{sessionpg.SecurityKeyMFARecordMigrationSource{Schema: "session_store", PreviousConstraint: "session_record_binding_v9", Version: 8007}, 8007},
	} {
		steps, err := selected.source.Load(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range steps {
			if step.Version() < selected.from {
				continue
			}
			if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
				t.Fatal("password/MFA session record history", step.Name(), err)
			}
		}
	}
}

func TestOperationActiveTeamTOTPWorkFencesFactorGeneration(t *testing.T) {
	proveActiveTeamFactorWork(t, "totp")
}

// An OTP- or security-key-completed password session selects its team at its
// factor generation, and the Work's own fence sees a later generation change.
func TestOperationActiveTeamOTPWorkFencesFactorGeneration(t *testing.T) {
	proveActiveTeamFactorWork(t, "otp")
}

func TestOperationActiveTeamSecurityKeyWorkFencesFactorGeneration(t *testing.T) {
	proveActiveTeamFactorWork(t, "security-key")
}

// A core-prepared membership mutation authenticates the owner's OTP- or
// security-key-completed password session and fences its factor in Work: a
// later factor generation denies the next mutation.
func TestOperationAddMemberOTPSessionFencesFactorGeneration(t *testing.T) {
	proveAddMemberFactorWork(t, "otp")
}

func TestOperationAddMemberSecurityKeySessionFencesFactorGeneration(t *testing.T) {
	proveAddMemberFactorWork(t, "security-key")
}

func proveAddMemberFactorWork(t *testing.T, method string) {
	f := newActiveOrganizationFixture(t)
	installPasswordTOTPSessionRecords(t, f)
	installPasswordMFAFactorHistory(t, f)
	service, _, sessions, _ := activeTeamNativeService(t, f, true)
	create := func(slug string) organization.ID {
		t.Helper()
		id, err := identity.NewSubjectID()
		if err != nil {
			t.Fatal(err)
		}
		prepared, err := service.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: f.owner, CommandID: commandID(t), ID: organization.ID(id), Slug: slug, Name: slug, CorrelationID: slug}, "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		if result, err := service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("native organization creation", err)
		}
		return organization.ID(id)
	}
	first, second := create("mfa-member-first-"+method), create("mfa-member-second-"+method)
	single := activeTeamNativeOriginal(t, f, sessions, f.owner, session.CredentialBearer)
	completeCookieMemberWithFactor(t, f, single, method)
	if original := activeTeamNativeOriginal(t, f, sessions, f.owner, session.CredentialBearer); original.MFAAuthentication() == (session.MFAAuthentication{}) {
		t.Fatal("the owner session did not become password/MFA")
	}
	add := func(org organization.ID) error {
		t.Helper()
		prepared, err := service.PrepareAddMember(f.ctx, organization.MemberRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: org, UserID: f.memberID, Role: organization.RoleMember, OrganizationVersion: 1, CorrelationID: "mfa-member-" + method}, "127.0.0.1")
		if err != nil {
			return err
		}
		result, err := service.Execute(f.ctx, prepared)
		if err == nil && result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("membership admission did not commit", result.Receipt.Outcome)
		}
		return err
	}
	if err := add(first); err != nil {
		t.Fatal("a password/MFA owner session could not add a member", method, err)
	}
	spec, _ := single.Bindings()
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, string(spec.TenantID), string(spec.UserID)); err != nil {
		t.Fatal(err)
	}
	if err := add(second); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("a membership mutation ignored the owner's moved factor generation", method, err)
	}
	var members int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3`, string(spec.TenantID), string(second), string(f.memberID)).Scan(&members); err != nil || members != 0 {
		t.Fatal("a refused membership mutation added the member", err, members)
	}
}

func proveActiveTeamFactorWork(t *testing.T, method string) {
	f := newActiveOrganizationFixture(t)
	installPasswordTOTPSessionRecords(t, f)
	if method != "totp" {
		installPasswordMFAFactorHistory(t, f)
	}
	service, operations, sessions, preferences := activeTeamNativeService(t, f, true)
	org := f.create(t, "native-active-team-"+method)
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	team := organization.ID(id)
	prepared, err := service.PrepareCreateTeam(f.ctx, organization.CreateTeamRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: org, TeamID: team, OrganizationVersion: 2, Name: "totp-team", CorrelationID: "totp-team"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native team creation", err)
	}
	prepared, err = service.PrepareAddTeamMember(f.ctx, organization.TeamMemberRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: org, TeamID: team, UserID: f.memberID, OrganizationVersion: 3, TeamVersion: 1, OrganizationMemberVersion: 1, CorrelationID: "totp-team-member"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := service.Execute(f.ctx, prepared); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native team membership", err)
	}
	single := activeTeamNativeOriginal(t, f, sessions, f.cookieMember, session.CredentialCookie)
	generation := completeCookieMemberWithFactor(t, f, single, method)
	original := activeTeamNativeOriginal(t, f, sessions, f.cookieMember, session.CredentialCookie)
	if original.MFAAuthentication() == (session.MFAAuthentication{}) {
		t.Fatal("the cookie member session did not become password/MFA")
	}
	spec, _ := original.Bindings()
	admit := func(ctx context.Context, user identity.UserID) error { return ctx.Err() }
	request := organization.TeamActiveSetRequest{Authentication: organization.TeamActiveSetAuthentication{TenantID: baselineTenant, Cookie: f.cookieMember.Bearer, CSRF: f.cookieMemberCSRF}, SessionID: spec.SessionID, TeamID: organization.OptionalTeamID{Present: true, Value: team}, IdempotencyKey: selectionKey(t, "totp-team-select"), CorrelationID: "totp-team"}
	out, err := operations.TeamActiveSet(f.ctx, request, "127.0.0.1", admit)
	if err != nil || out.Selection.TeamID != request.TeamID {
		t.Fatal("a password/MFA session could not select its team at its factor generation", err)
	}
	preference := func() (uint64, string) {
		t.Helper()
		current, err := preferences.ReadTeamSelection(f.ctx, original)
		if err != nil {
			t.Fatal(err)
		}
		return current.PreferenceVersion, current.Selection.TeamID
	}
	if version, selected := preference(); version != 1 || selected != string(team) {
		t.Fatal("committed password/MFA selection is not durable")
	}
	// Move the factor generation after observation, when the clear command is
	// reserved and before its Work, so only the Work's own factor fence sees it.
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.move_team_selection_factor() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.purpose='identity.organization.team.active-set' THEN UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=NEW.tenant_id AND user_id='`+string(spec.UserID)+`'; END IF; RETURN NEW; END $$; CREATE TRIGGER move_team_selection_factor AFTER INSERT ON identity.commands FOR EACH ROW EXECUTE FUNCTION public.move_team_selection_factor()`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER move_team_selection_factor ON identity.commands; DROP FUNCTION public.move_team_selection_factor()`); err != nil {
			t.Error("owned trigger cleanup", err)
		}
	}()
	clear := request
	clear.TeamID, clear.IdempotencyKey = organization.OptionalTeamID{}, selectionKey(t, method+"-team-clear")
	denied, err := operations.TeamActiveSet(f.ctx, clear, "127.0.0.1", admit)
	if err == nil || denied != (organization.TeamActiveSetResult{}) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("team-selection Work ignored a factor generation change after observation", err)
	}
	var current uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text::bigint FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, string(spec.TenantID), string(spec.UserID)).Scan(&current); err != nil || current != generation+1 {
		t.Fatal("the factor generation did not move between observation and Work", err, current)
	}
	if version, selected := preference(); version != 1 || selected != string(team) {
		t.Fatal("a refused password/MFA selection changed the preference")
	}
}

func totpCommandBytes(t *testing.T, id identity.CommandID) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil || len(raw) != 16 {
		t.Fatal("command ID bytes", err)
	}
	return raw
}
