package organization_test

import (
	"context"
	"errors"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// mfaPasswordCoreFixture authenticates the policy fixture's actor with a
// completed password session of the given MFA method through a core Service
// whose Config selects MFAPassword or not. It exercises the core read check,
// not native factor fencing.
func mfaPasswordCoreFixture(t *testing.T, method string, selected bool, build ...func(session.SessionSpec, session.AuthoritySnapshotSpec, session.MFAAuthenticationSpec) (session.Session, error)) (*organization.Service, organization.ReadRequest, *policyOwner) {
	t.Helper()
	var observed *policyReader
	_, authentication, clock, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(r *policyReader, owner *policyOwner) organization.Repository {
		observed = r
		return owner
	})
	policy.outcome = authorization.Allow
	spec, err := observed.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.ID = "AwMDAwMDAwMDAwMDAwMDAw"
	spec.Authentication.Proof.Purpose = "identity.password.mfa-primary"
	remember, err := spec.Remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factorSpec := session.MFAAuthenticationSpec{
		CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: identity.CommandID(spec.Authentication.Proof.ID),
		ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1},
		Method: method, FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1,
		FactorAuthorityVersion: 1, ContinuationVersion: 1, Remember: remember,
		VerifiedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt,
	}
	if method == "recovery-code" {
		factorSpec.RecoverySetID, factorSpec.RecoverySetVersion = "BwcHBwcHBwcHBwcHBwcHBw", 1
	}
	var record session.Session
	if len(build) == 1 {
		record, err = build[0](spec, vector, factorSpec)
	} else {
		var factor session.MFAAuthentication
		factor, err = session.NewMFAAuthentication(factorSpec)
		if err == nil {
			record, err = session.NewSessionWithPasswordMFA(spec, factor)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	spec, _ = record.Bindings()
	reader := &mfaOrganizationSessionReader{observation: observed.observation}
	reader.observation.Session, reader.observation.Current = record, spec.Authority
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := organization.NewService(sessions, owner, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, MFAPassword: selected, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return service, organization.ReadRequest{Authentication: authentication, OrganizationID: owner.view.Organization.ID, CorrelationID: "mfa-core-read"}, owner
}

func TestCoreServiceAuthenticatesTOTPSessionsOnlyWhenSelected(t *testing.T) {
	unselected, request, _ := mfaPasswordCoreFixture(t, "totp", false)
	if _, err := unselected.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("a password/TOTP session authenticated without MFAPassword", err)
	}
	selected, request, _ := mfaPasswordCoreFixture(t, "totp", true)
	if _, err := selected.Get(t.Context(), request); err != nil {
		t.Fatal("a selected password/TOTP session was refused", err)
	}
}

func TestCoreServiceAuthenticatesOTPAndSecurityKeySessionsOnlyWhenSelected(t *testing.T) {
	for _, method := range []string{"otp", "security-key"} {
		unselected, request, _ := mfaPasswordCoreFixture(t, method, false)
		if _, err := unselected.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("a password/MFA session authenticated without MFAPassword", method, err)
		}
		selected, request, _ := mfaPasswordCoreFixture(t, method, true)
		if _, err := selected.Get(t.Context(), request); err != nil {
			t.Fatal("a selected password/MFA session was refused", method, err)
		}
	}
}

func TestCoreServiceRefusesOtherSessionProfilesEvenWhenSelected(t *testing.T) {
	for name, build := range map[string]func(session.SessionSpec, session.AuthoritySnapshotSpec, session.MFAAuthenticationSpec) (session.Session, error){
		"recovery-code": func(spec session.SessionSpec, _ session.AuthoritySnapshotSpec, f session.MFAAuthenticationSpec) (session.Session, error) {
			factor, err := session.NewMFAAuthentication(f)
			if err != nil {
				return session.Session{}, err
			}
			return session.NewSessionWithPasswordMFA(spec, factor)
		},
		// MFA records never carry an organization; the organization-scoped
		// profile is a selected single-factor password session.
		"organization-scoped": func(spec session.SessionSpec, v session.AuthoritySnapshotSpec, _ session.MFAAuthenticationSpec) (session.Session, error) {
			v.Factor = session.OptionalAuthorityBinding{}
			v.ActiveOrganizationID = "organization-a"
			v.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization", Version: 1}}
			var err error
			if spec.Authority, err = session.NewAuthoritySnapshot(v); err != nil {
				return session.Session{}, err
			}
			spec.Authentication.Proof.Purpose = "session-issue"
			return session.NewSession(spec)
		},
		"passkey": func(spec session.SessionSpec, v session.AuthoritySnapshotSpec, f session.MFAAuthenticationSpec) (session.Session, error) {
			v.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey", Version: 1}}
			var err error
			if spec.Authority, err = session.NewAuthoritySnapshot(v); err != nil {
				return session.Session{}, err
			}
			spec.Authentication.Proof.Method = "passkey"
			spec.Authentication.Proof.Assurance = authentication.AssurancePhishingResistant
			spec.Authentication.Proof.Purpose = session.PasskeyMFAPrimaryPurpose
			factor, err := session.NewMFAAuthentication(f)
			if err != nil {
				return session.Session{}, err
			}
			return session.NewSessionWithPasskeyMFA(spec, factor)
		},
	} {
		t.Run(name, func(t *testing.T) {
			method := "totp"
			if name == "recovery-code" {
				method = "recovery-code"
			}
			service, request, _ := mfaPasswordCoreFixture(t, method, true, build)
			if _, err := service.Get(t.Context(), request); !errors.Is(err, organization.ErrForbidden) {
				t.Fatal("another session profile authenticated", err)
			}
		})
	}
}

// mfaDeletionPreparationFixture prepares the policy fixture's archived
// organization for deletion through a core Service that authenticates a
// completed password/TOTP session, with a TOTP step-up for delete; use
// mfaDeletionPreparationFixtureFor for other completing factors.
func mfaDeletionPreparationFixture(t *testing.T) (*organization.DeletionPreparer, organization.DeletionPrepareRequest, *policyOwner) {
	t.Helper()
	return mfaDeletionPreparationFixtureFor(t, "totp")
}

// mfaDeletionPreparationFixtureFor is mfaDeletionPreparationFixture for a
// password session completed by method.
func mfaDeletionPreparationFixtureFor(t *testing.T, method string) (*organization.DeletionPreparer, organization.DeletionPrepareRequest, *policyOwner) {
	t.Helper()
	s, read, owner := mfaPasswordCoreFixture(t, method, true)
	now := time.Date(2026, 10, 18, 12, 0, 1, 0, time.UTC)
	key, err := organization.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	var consumers []organization.DeletionConsumerContract
	for _, id := range organization.OrganizationDeletionConsumers() {
		consumers = append(consumers, organization.NewDeletionConsumerContract(id, 1))
	}
	view := owner.view.Organization
	plan, err := organization.NewDeletionPlan(organization.DeletionPlanSpec{Key: organization.DeletionPlanKey{TenantID: view.TenantID, OrganizationID: view.ID, CascadeID: key, Generation: 1}, OrganizationVersion: view.Version, ProfileVersion: 1, ArchivedAt: now.Add(-organization.DeletionRestoreWindow), ConsumerManifestVersion: "organization-delete-v1", Consumers: consumers})
	if err != nil {
		t.Fatal(err)
	}
	owner.view.Organization.Active = false
	hold := organization.OrganizationHoldRecord{TenantID: view.TenantID, OrganizationID: view.ID, OrganizationVersion: view.Version, Version: 1, State: organization.OrganizationHoldUnheld}
	reader := &deletionPlanReader{observation: organization.DeletionPlanObservation{Plan: plan, Organization: owner.view.Organization, Actor: owner.view.Actor, OwnerCount: owner.view.OwnerCount, State: organization.LifecycleArchived, Hold: hold}}
	p, err := organization.NewDeletionPreparer(s, reader, organization.DeletionPreparationConfig{Version: 1, ProofAudience: "organization-action", ConsumerManifestVersion: "organization-delete-v1", Consumers: consumers})
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	issued := now.Add(-time.Second)
	proof := authentication.ReauthenticationProof{Proof: authentication.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: string(view.TenantID), Subject: "actor", Method: "totp", Assurance: authentication.AssuranceMultiFactor, Purpose: authentication.Purpose(organization.Delete), Audience: "organization-action", IssuedAt: issued, ExpiresAt: issued.Add(5 * time.Minute)}, SessionID: "session-a", SessionVersion: 1, Action: string(organization.Delete)}
	spec, _ := plan.Spec()
	return p, organization.DeletionPrepareRequest{Authentication: read.Authentication, CommandID: command, Key: spec.Key, OrganizationVersion: view.Version, PlanDigest: plan.Digest(), Reason: "organization-closure", CorrelationID: "deletion", Proof: proof}, owner
}

func TestDeletionPreparationAdmitsTOTPStepUpForPasswordMFASessions(t *testing.T) {
	p, req, owner := mfaDeletionPreparationFixture(t)
	prepared, err := p.Prepare(t.Context(), req)
	if err != nil {
		t.Fatal("a password/TOTP owner could not prepare deletion with a delete step-up", err)
	}
	if in, err := prepared.Input(); err != nil || in.Proof != req.Proof || owner.writes != 0 {
		t.Fatal("step-up preparation changed proof custody or wrote", err)
	}
	for name, change := range map[string]func(*organization.DeletionPrepareRequest){
		"password proof": func(r *organization.DeletionPrepareRequest) {
			r.Proof.Proof.Method, r.Proof.Proof.Assurance, r.Proof.Proof.Purpose = "password", authentication.AssuranceSingleFactor, "identity.password.verify"
		},
		"archive step-up": func(r *organization.DeletionPrepareRequest) {
			r.Proof.Proof.Purpose = authentication.Purpose(organization.Archive)
		},
		"single-factor totp": func(r *organization.DeletionPrepareRequest) {
			r.Proof.Proof.Assurance = authentication.AssuranceSingleFactor
		},
		"step-up for another action": func(r *organization.DeletionPrepareRequest) { r.Proof.Action = string(organization.Archive) },
		"restore step-up": func(r *organization.DeletionPrepareRequest) {
			r.Proof.Proof.Purpose = authentication.Purpose(organization.Restore)
		},
		"another subject": func(r *organization.DeletionPrepareRequest) { r.Proof.Proof.Subject = "target" },
		"another tenant":  func(r *organization.DeletionPrepareRequest) { r.Proof.Proof.Tenant = "tenant-b" },
		"another session": func(r *organization.DeletionPrepareRequest) { r.Proof.SessionID = "session-b" },
		"stale proof": func(r *organization.DeletionPrepareRequest) {
			r.Proof.Proof.IssuedAt = r.Proof.Proof.IssuedAt.Add(-15 * time.Minute)
			r.Proof.Proof.ExpiresAt = r.Proof.Proof.IssuedAt.Add(20 * time.Minute)
		},
		"expired proof": func(r *organization.DeletionPrepareRequest) {
			r.Proof.Proof.IssuedAt = r.Proof.Proof.IssuedAt.Add(-5 * time.Minute)
			r.Proof.Proof.ExpiresAt = r.Proof.Proof.IssuedAt.Add(5 * time.Minute)
		},
		"other audience": func(r *organization.DeletionPrepareRequest) { r.Proof.Proof.Audience = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			p, req, owner := mfaDeletionPreparationFixture(t)
			change(&req)
			if _, err := p.Prepare(t.Context(), req); !errors.Is(err, organization.ErrForbidden) || owner.writes != 0 {
				t.Fatal("a password/TOTP owner prepared deletion with the wrong proof", err)
			}
		})
	}
}

// TestDeletionPreparationBindsTOTPStepUpToThePlannedOrganization proves a
// delete step-up carries no organization of its own: the request is bound
// to the cited plan's organization, so another organization is refused.
func TestDeletionPreparationBindsTOTPStepUpToThePlannedOrganization(t *testing.T) {
	p, req, owner := mfaDeletionPreparationFixture(t)
	req.Key.OrganizationID = "other-org"
	if _, err := p.Prepare(t.Context(), req); !errors.Is(err, organization.ErrForbidden) || owner.writes != 0 {
		t.Fatal("a delete step-up prepared deletion of another organization", err)
	}
}

func TestDeletionPreparationRefusesTOTPStepUpForSingleFactorSessions(t *testing.T) {
	p, req, _, owner, _, at := deletionPreparationFixture(t)
	req.Proof.Proof.Method, req.Proof.Proof.Assurance, req.Proof.Proof.Purpose = "totp", authentication.AssuranceMultiFactor, authentication.Purpose(organization.Delete)
	req.Proof.Proof.IssuedAt, req.Proof.Proof.ExpiresAt = at.now.Add(-time.Second), at.now.Add(5*time.Minute)
	if _, err := p.Prepare(t.Context(), req); !errors.Is(err, organization.ErrForbidden) || owner.writes != 0 {
		t.Fatal("a single-factor session prepared deletion with a TOTP step-up", err)
	}
}

// Deletion follows the owner action rule: a password session completed by
// TOTP, OTP or a security key prepares deletion with a TOTP, OTP or
// security-key delete step-up, the proof's kind selecting the native
// profile, without writing.
// A password proof still needs a single-factor session.
func TestDeletionPreparationAdmitsTOTPAndOTPProofsForPasswordMFASessions(t *testing.T) {
	for _, method := range []string{"totp", "otp", "security-key"} {
		for _, proofMethod := range []string{"totp", "otp", "security-key"} {
			p, req, owner := mfaDeletionPreparationFixtureFor(t, method)
			req.Proof.Proof.Method = proofMethod
			prepared, err := p.Prepare(t.Context(), req)
			if err != nil {
				t.Fatal("a password/MFA owner could not prepare deletion", method, proofMethod, err)
			}
			if in, err := prepared.Input(); err != nil || in.Proof != req.Proof || owner.writes != 0 {
				t.Fatal("step-up preparation changed proof custody or wrote", method, proofMethod, err)
			}
		}
	}
	p, req, owner := mfaDeletionPreparationFixtureFor(t, "otp")
	req.Proof.Proof.Method, req.Proof.Proof.Assurance = "otp", authentication.AssuranceSingleFactor
	if _, err := p.Prepare(t.Context(), req); !errors.Is(err, organization.ErrForbidden) || owner.writes != 0 {
		t.Fatal("a single-factor OTP delete proof prepared deletion", err)
	}
}
