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
	spec, _ := original.Bindings()
	enrollment, _ := identity.NewCommandID()
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,'identity.mfa.enable',decode(repeat('02',32),'hex'),1,decode('01','hex'))`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,'identity.mfa.enable')`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, totpCommandBytes(t, enrollment), string(spec.TenantID)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.totp_factors(tenant_id,user_id,factor_id,state,enrollment_version,row_version,algorithm,digits,period_seconds,skew_steps,issuer,encrypted_secret,created_command_id,created_purpose,created_at,enrollment_expires_at,confirmed_at) VALUES($1,$2,'BgYGBgYGBgYGBgYGBgYGBg',2,1,1,'SHA1',6,30,1,'fixture',decode('01','hex'),$3,'identity.mfa.enable',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',clock_timestamp())`, string(spec.TenantID), string(spec.UserID), totpCommandBytes(t, enrollment)); err != nil {
		t.Fatal("confirmed TOTP fixture", err)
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
	if record["Schema"] != float64(2) {
		t.Fatal("cookie member session is not a bearer-free CSRF password record", record["Schema"])
	}
	record["Schema"] = 12
	authentication := record["Authentication"].(map[string]any)
	proof := authentication["Proof"].(map[string]any)
	proof["ID"], proof["Purpose"] = "AwMDAwMDAwMDAwMDAwMDAw", session.PasswordMFAPrimaryPurpose
	record["Authority"].(map[string]any)["Factor"] = map[string]any{"Present": true, "Binding": map[string]any{"ScopeKey": key, "Version": generation}}
	record["MFA"] = map[string]any{
		"CommandID": "BAQEBAQEBAQEBAQEBAQEBA", "PrimaryCommandID": "AwMDAwMDAwMDAwMDAwMDAw", "ContinuationID": "BQUFBQUFBQUFBQUFBQUFBQ",
		"ContinuationScopeDigest": append([]int{1}, make([]int, 31)...), "Method": "totp", "FactorID": "BgYGBgYGBgYGBgYGBgYGBg",
		"EnrollmentVersion": 1, "FactorAuthorityVersion": generation, "ContinuationVersion": 1, "Remember": record["Remember"],
		"VerifiedAt": record["IssuedAt"], "ValidUntil": proof["ExpiresAt"],
	}
	completed, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE session_store.sessions SET record=$3::jsonb WHERE tenant_id=$1 AND session_id=$2`, string(spec.TenantID), spec.SessionID, string(completed)); err != nil {
		t.Fatal("completed password/TOTP session record", err)
	}
	return generation
}

func TestOperationActiveTeamTOTPWorkFencesFactorGeneration(t *testing.T) {
	f := newActiveOrganizationFixture(t)
	installPasswordTOTPSessionRecords(t, f)
	service, operations, sessions, preferences := activeTeamNativeService(t, f, true)
	org := f.create(t, "native-active-team-totp")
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
	generation := completeCookieMemberWithTOTP(t, f, single)
	original := activeTeamNativeOriginal(t, f, sessions, f.cookieMember, session.CredentialCookie)
	if original.MFAAuthentication() == (session.MFAAuthentication{}) {
		t.Fatal("the cookie member session did not become password/TOTP")
	}
	spec, _ := original.Bindings()
	admit := func(ctx context.Context, user identity.UserID) error { return ctx.Err() }
	request := organization.TeamActiveSetRequest{Authentication: organization.TeamActiveSetAuthentication{TenantID: baselineTenant, Cookie: f.cookieMember.Bearer, CSRF: f.cookieMemberCSRF}, SessionID: spec.SessionID, TeamID: organization.OptionalTeamID{Present: true, Value: team}, IdempotencyKey: selectionKey(t, "totp-team-select"), CorrelationID: "totp-team"}
	out, err := operations.TeamActiveSet(f.ctx, request, "127.0.0.1", admit)
	if err != nil || out.Selection.TeamID != request.TeamID {
		t.Fatal("a password/TOTP session could not select its team at its factor generation", err)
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
		t.Fatal("committed password/TOTP selection is not durable")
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
	clear.TeamID, clear.IdempotencyKey = organization.OptionalTeamID{}, selectionKey(t, "totp-team-clear")
	denied, err := operations.TeamActiveSet(f.ctx, clear, "127.0.0.1", admit)
	if err == nil || denied != (organization.TeamActiveSetResult{}) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("team-selection Work ignored a factor generation change after observation", err)
	}
	var current uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text::bigint FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, string(spec.TenantID), string(spec.UserID)).Scan(&current); err != nil || current != generation+1 {
		t.Fatal("the factor generation did not move between observation and Work", err, current)
	}
	if version, selected := preference(); version != 1 || selected != string(team) {
		t.Fatal("a refused password/TOTP selection changed the preference")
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
