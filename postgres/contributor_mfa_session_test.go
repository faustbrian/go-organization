package postgres

import (
	"errors"
	"testing"
	"time"

	proof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

// mfaActorSessionFixture builds one genuine single-factor password session
// and its completed password/TOTP counterpart for the same actor, with the
// native authority keys the admission derivations require.
func mfaActorSessionFixture(t *testing.T, method string) (ContributorConfig, session.Session, session.Session, identity.CommandBinding) {
	t.Helper()
	issued := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "organization-test", AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	kernelKeys, err := kernel.KernelAuthorityKeys(kernel.DirectoryAuthorityQuery{GlobalAuthorityID: profile.GlobalAuthorityID, TenantID: "tenant"}, "actor")
	if err != nil {
		t.Fatal(err)
	}
	sessionKeys, err := sessionpg.SessionAuthorityKeys("tenant", "actor", "family-a", "session-a")
	if err != nil {
		t.Fatal(err)
	}
	policyKey, err := (authority.AuthorityScope{TenantID: "tenant", PolicyNamespace: profile.PolicyNamespace, SubjectID: "actor"}).Key()
	if err != nil {
		t.Fatal(err)
	}
	bind := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	vector := session.AuthoritySnapshotSpec{
		Global: bind(kernelKeys.Global), Tenant: bind(kernelKeys.Tenant), User: bind(kernelKeys.User), Identifier: bind(kernelKeys.Identifier), Credential: bind(kernelKeys.Credential),
		SessionFamily: bind(sessionKeys.Family), Session: bind(sessionKeys.Session), Authorization: bind(policyKey),
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(key, "tenant")
	if err != nil {
		t.Fatal(err)
	}
	spec := session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant", UserID: "actor", Audience: profile.Audience, Version: 1, FamilyVersion: 1, Remember: remember, Lookup: digest, IssuedAt: issued, LastActivityAt: issued,
		Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: proof.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant", Subject: "actor", Method: "password", Assurance: proof.AssuranceSingleFactor, Purpose: "session-issue", Audience: profile.Audience, IssuedAt: issued.Add(-time.Second), ExpiresAt: issued.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	single, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	factorKey, err := mfapg.FactorAuthorityKey("tenant", "actor")
	if err != nil {
		t.Fatal(err)
	}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factorKey, Version: 3}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.ID = "AwMDAwMDAwMDAwMDAwMDAw"
	spec.Authentication.Proof.Purpose = session.PasswordMFAPrimaryPurpose
	rememberSpec, err := remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factorSpec := session.MFAAuthenticationSpec{
		CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: identity.CommandID(spec.Authentication.Proof.ID),
		ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1},
		Method: method, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 2,
		FactorAuthorityVersion: 3, ContinuationVersion: 1, Remember: rememberSpec,
		VerifiedAt: issued, ValidUntil: spec.Authentication.Proof.ExpiresAt,
	}
	if method == "recovery-code" {
		factorSpec.RecoverySetID, factorSpec.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 1
	}
	factor, err := session.NewMFAAuthentication(factorSpec)
	if err != nil {
		t.Fatal(err)
	}
	completed, err := session.NewSessionWithPasswordMFA(spec, factor)
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "actor", ActorID: "actor", ActorKind: authorization.SubjectUser}
	return ContributorConfig{Profile: profile}, single, completed, binding
}

func TestOriginalActorAdmissionAdmitsTOTPSessionsOnlyWhenSelected(t *testing.T) {
	config, single, completed, binding := mfaActorSessionFixture(t, "totp")
	for _, selected := range []bool{false, true} {
		config.MFAPassword = selected
		if _, _, _, err := originalActorAdmission(config, single, binding); err != nil {
			t.Fatal("single-factor password session denied", selected, err)
		}
	}
	config.MFAPassword = false
	if _, _, _, err := originalActorAdmission(config, completed, binding); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("password/TOTP session admitted without the opt-in", err)
	}
	config.MFAPassword = true
	if _, credential, _, err := originalActorAdmission(config, completed, binding); err != nil || credential == (kernel.CredentialAdmission{}) {
		t.Fatal("selected password/TOTP session denied", err)
	}
}

func TestOriginalActorAdmissionAdmitsOTPAndSecurityKeySessionsOnlyWhenSelected(t *testing.T) {
	for _, method := range []string{"otp", "security-key"} {
		config, _, completed, binding := mfaActorSessionFixture(t, method)
		config.MFAPassword = false
		if _, _, _, err := originalActorAdmission(config, completed, binding); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("password/MFA session admitted without the opt-in", method, err)
		}
		config.MFAPassword = true
		if _, credential, _, err := originalActorAdmission(config, completed, binding); err != nil || credential == (kernel.CredentialAdmission{}) {
			t.Fatal("selected password/MFA session denied", method, err)
		}
	}
}

func TestOriginalActorAdmissionDeniesRecoveryCodeSessions(t *testing.T) {
	config, _, completed, binding := mfaActorSessionFixture(t, "recovery-code")
	config.MFAPassword = true
	if _, _, _, err := originalActorAdmission(config, completed, binding); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("recovery-code session admitted", err)
	}
}

func TestRequireActorSessionFactorDeniesBeforeWork(t *testing.T) {
	_, _, recovery, _ := mfaActorSessionFixture(t, "recovery-code")
	if err := requireActorSessionFactor(t.Context(), kernel.Work{}, nil, recovery, "actor"); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("recovery-code session reached the factor fence", err)
	}
	for _, method := range []string{"totp", "otp", "security-key"} {
		_, _, completed, _ := mfaActorSessionFixture(t, method)
		if err := requireActorSessionFactor(t.Context(), kernel.Work{}, nil, completed, "other"); !errors.As(err, new(identity.ForbiddenError)) {
			t.Fatal("another user's session fenced for the actor", method, err)
		}
		// Admitted methods still need genuine organization Work.
		if err := requireActorSessionFactor(t.Context(), kernel.Work{}, nil, completed, "actor"); err == nil {
			t.Fatal("factor fence ran outside organization Work", method)
		}
	}
}

func TestUnknownMFAMethodCannotFormASession(t *testing.T) {
	// An unknown method never reaches admission: the session owner refuses
	// to construct its record.
	if _, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{
		CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: "AwMDAwMDAwMDAwMDAwMDAw",
		ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1},
		Method: "sms-magic", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1,
		FactorAuthorityVersion: 1, ContinuationVersion: 1,
		VerifiedAt: time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC), ValidUntil: time.Date(2026, 12, 15, 12, 1, 0, 0, time.UTC),
	}); err == nil {
		t.Fatal("an unknown MFA method formed a session record")
	}
}

func TestMFAPasswordRefusesSingleFactorProfiles(t *testing.T) {
	if mfaPasswordProfileConflict(ContributorConfig{MFAPassword: true}) || mfaPasswordProfileConflict(ContributorConfig{ActiveOrganization: true, ActiveTeam: &ActiveTeamConfig{}}) || mfaPasswordProfileConflict(ContributorConfig{MFAPassword: true, ActiveOrganization: true, ActiveTeam: &ActiveTeamConfig{}}) {
		t.Fatal("a compatible profile was refused")
	}
	for name, c := range map[string]ContributorConfig{
		"owner transfer": {MFAPassword: true, OwnerTransferPrimary: &passwordpg.ActionPrimarySource{}},
		"lifecycle":      {MFAPassword: true, Lifecycle: organization.LifecycleConfig{Version: 1}},
	} {
		if !mfaPasswordProfileConflict(c) {
			t.Fatal("MFAPassword combined with a single-factor profile", name)
		}
		if _, err := NewContributor(nil, c); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("the constructor accepted the conflict", name, err)
		}
	}
}

func TestMFAPasswordAdmitsTOTPOwnerProfiles(t *testing.T) {
	password, totp := &passwordpg.ActionPrimarySource{}, &passwordpg.ActionPrimarySource{}
	if mfaPasswordProfileConflict(ContributorConfig{MFAPassword: true, OwnerTransferPrimary: password, OwnerTransferTOTPPrimary: totp}) || mfaPasswordProfileConflict(ContributorConfig{MFAPassword: true, Lifecycle: organization.LifecycleConfig{Version: 1}, ArchiveTOTPPrimary: totp, RestoreTOTPPrimary: totp}) {
		t.Fatal("an owner profile with its TOTP profile was refused")
	}
	if !mfaPasswordProfileConflict(ContributorConfig{MFAPassword: true, Lifecycle: organization.LifecycleConfig{Version: 1}, ArchiveTOTPPrimary: totp}) {
		t.Fatal("lifecycle admitted without both TOTP profiles")
	}
	// A TOTP profile must be a genuine TOTP source beside its password
	// profile, and needs MFAPassword; zero sources are neither.
	for name, c := range map[string]ContributorConfig{
		"without MFAPassword":    {OwnerTransferPrimary: password, OwnerTransferTOTPPrimary: totp},
		"without password":       {MFAPassword: true, OwnerTransferTOTPPrimary: totp},
		"not a TOTP source":      {MFAPassword: true, OwnerTransferPrimary: password, OwnerTransferTOTPPrimary: totp},
		"lifecycle not a source": {MFAPassword: true, ArchivePrimary: password, ArchiveTOTPPrimary: totp},
	} {
		if validTOTPPrimaries(c) {
			t.Fatal("an invalid TOTP owner profile was accepted", name)
		}
	}
	if !validTOTPPrimaries(ContributorConfig{}) {
		t.Fatal("no TOTP profile was refused")
	}
	// An OTP profile needs the operation's password profile and MFAPassword,
	// and must be a genuine OTP source; an OTP profile alone satisfies
	// MFAPassword.
	if mfaPasswordProfileConflict(ContributorConfig{MFAPassword: true, OwnerTransferPrimary: password, OwnerTransferOTPPrimary: totp}) || mfaPasswordProfileConflict(ContributorConfig{MFAPassword: true, Lifecycle: organization.LifecycleConfig{Version: 1}, ArchiveOTPPrimary: totp, RestoreTOTPPrimary: totp}) {
		t.Fatal("an owner profile with only its OTP profile was refused")
	}
	for name, c := range map[string]ContributorConfig{
		"OTP without MFAPassword": {OwnerTransferPrimary: password, OwnerTransferTOTPPrimary: totp, OwnerTransferOTPPrimary: totp},
		"OTP without password":    {MFAPassword: true, OwnerTransferOTPPrimary: totp},
		"OTP not an OTP source":   {MFAPassword: true, OwnerTransferPrimary: password, OwnerTransferTOTPPrimary: totp, OwnerTransferOTPPrimary: totp},
		"lifecycle OTP alone":     {MFAPassword: true, ArchivePrimary: password, ArchiveOTPPrimary: totp},
	} {
		if validTOTPPrimaries(c) {
			t.Fatal("an invalid OTP owner profile was accepted", name)
		}
	}
}

func TestOrganizationActionPrimaryFollowsTheProofKind(t *testing.T) {
	password, totp, otp, key := &passwordpg.ActionPrimarySource{}, &passwordpg.ActionPrimarySource{}, &passwordpg.ActionPrimarySource{}, &passwordpg.ActionPrimarySource{}
	for _, c := range []struct {
		enrolled bool
		method   string
		want     *passwordpg.ActionPrimarySource
	}{
		{true, "totp", totp}, {true, "otp", otp}, {true, "security-key", key}, {true, "password", nil}, {true, "passkey", nil}, {true, "", nil},
		{false, "password", password}, {false, "totp", password},
	} {
		if got := preparedPrimary(c.enrolled, c.method, password, totp, otp, key); got != c.want {
			t.Fatal("wrong profile for the proof kind", c.enrolled, c.method)
		}
	}
	if preparedPrimary(true, "security-key", password, totp, otp, nil) != nil {
		t.Fatal("a security-key proof used another kind's profile")
	}
	if factorPrimary("otp", totp, nil, key) != nil || factorPrimary("totp", nil, otp, key) != nil || factorPrimary("security-key", totp, otp, nil) != nil {
		t.Fatal("a missing profile fell back to another factor kind")
	}
}

func TestOriginalOrganizationSessionAdmissionSelectsTOTPOnlyWhenSelected(t *testing.T) {
	config, single, completed, binding := mfaActorSessionFixture(t, "totp")
	binding.RecordID = "session-a"
	for _, selected := range []bool{false, true} {
		config.MFAPassword = selected
		if _, _, _, err := originalOrganizationSessionAdmission(config, single, binding); err != nil {
			t.Fatal("single-factor password session denied", selected, err)
		}
	}
	config.MFAPassword = false
	if _, _, _, err := originalOrganizationSessionAdmission(config, completed, binding); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("password/TOTP session entered organization selection without the opt-in", err)
	}
	config.MFAPassword = true
	if _, credential, _, err := originalOrganizationSessionAdmission(config, completed, binding); err != nil || credential == (kernel.CredentialAdmission{}) {
		t.Fatal("selected password/TOTP session denied organization selection", err)
	}
	// go-identity admits OTP and security-key sessions to organization
	// selection too; a recovery-code session stays refused.
	for _, method := range []string{"otp", "security-key"} {
		config, _, other, binding := mfaActorSessionFixture(t, method)
		binding.RecordID = "session-a"
		config.MFAPassword = true
		if _, _, _, err := originalOrganizationSessionAdmission(config, other, binding); err != nil {
			t.Fatal("selected password/MFA session denied organization selection", method, err)
		}
	}
	config, _, recovery, binding := mfaActorSessionFixture(t, "recovery-code")
	config.MFAPassword = true
	if _, _, _, err := originalOrganizationSessionAdmission(config, recovery, binding); err == nil {
		t.Fatal("recovery-code session entered organization selection")
	}
}

func TestDeletionPrimariesFollowMFAPassword(t *testing.T) {
	password, other := &passwordpg.ActionPrimarySource{}, &passwordpg.ActionPrimarySource{}
	if !validDeletionPrimaries(false, DeletionPlanConfig{Primary: password}) {
		t.Fatal("a single-factor graph refused its password proof")
	}
	for name, c := range map[string]struct {
		mfa    bool
		config DeletionPlanConfig
	}{
		"no password proof":               {false, DeletionPlanConfig{}},
		"MFAPassword without a factor":    {true, DeletionPlanConfig{Primary: password}},
		"TOTP without MFAPassword":        {false, DeletionPlanConfig{Primary: password, TOTPPrimary: other}},
		"OTP without MFAPassword":         {false, DeletionPlanConfig{Primary: password, OTPPrimary: other}},
		"TOTP profile not a TOTP source":  {true, DeletionPlanConfig{Primary: password, TOTPPrimary: other}},
		"OTP profile not an OTP source":   {true, DeletionPlanConfig{Primary: password, OTPPrimary: other}},
		"both profiles, neither a factor": {true, DeletionPlanConfig{Primary: password, TOTPPrimary: other, OTPPrimary: other}},
	} {
		if validDeletionPrimaries(c.mfa, c.config) {
			t.Fatal("deletion primaries accepted", name)
		}
	}
	totp, otp := &passwordpg.ActionPrimarySource{}, &passwordpg.ActionPrimarySource{}
	selected := DeletionPlanConfig{Primary: password, TOTPPrimary: totp, OTPPrimary: otp}
	if selected.deletionPrimary(false, "password") != password || selected.deletionPrimary(true, "totp") != totp || selected.deletionPrimary(true, "otp") != otp || selected.deletionPrimary(true, "password") != nil {
		t.Fatal("the delete proof profile does not follow the actor's factor state and proof kind")
	}
	if (DeletionPlanConfig{Primary: password, TOTPPrimary: totp}).deletionPrimary(true, "otp") != nil {
		t.Fatal("an OTP delete proof used another kind's profile")
	}
	key := &passwordpg.ActionPrimarySource{}
	if (DeletionPlanConfig{Primary: password, SecurityKeyPrimary: key}).deletionPrimary(true, "security-key") != key || (DeletionPlanConfig{Primary: password, TOTPPrimary: totp, OTPPrimary: otp}).deletionPrimary(true, "security-key") != nil {
		t.Fatal("the security-key delete proof does not select exactly its own profile")
	}
}
