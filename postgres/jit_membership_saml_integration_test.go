//go:build integration

package postgres_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// Only external preparation is controlled. The actual registered coordinator,
// capability participant, Kernel creator and membership owner supply all Work
// authority and mutations. This is not assertion verification or session proof.
type samlJITMembershipOwner struct {
	domain                 *kernel.SSOSAMLJITDomain
	repository             *organizationpg.Repository
	intent                 kernel.SSOSAMLJITIntent
	membership             organizationpg.ProviderJITMembership
	original               identity.Command
	declaration            kernel.CommandPlan
	retained               kernel.Work
	created, joined, final bool
	failAfterMembership    bool
	applyCalls             int
}

func (*samlJITMembershipOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.saml-login-callback", Version: 1}
}

func (*samlJITMembershipOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SSOSAMLSigninOperation()}
}

func (p *samlJITMembershipOwner) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.original || plan.Feature == nil || plan.Feature.Operation != kernel.SSOSAMLSigninOperation() || plan.Feature.Contributor != p.Descriptor() || plan.Capability == nil || p.declaration.Capability == nil || *plan.Capability != *p.declaration.Capability {
		return identity.ForbiddenError{}
	}
	return nil
}

func (*samlJITMembershipOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func (p *samlJITMembershipOwner) ValidateSSOSAMLSigninConsumption(command identity.Command, proof kernel.CapabilityPlan) error {
	if command != p.original || p.declaration.Capability == nil || proof != *p.declaration.Capability {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *samlJITMembershipOwner) ValidateFeaturePreparation(command identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(command, plan)
}

func (p *samlJITMembershipOwner) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, command identity.Command) error {
	spec, ok := command.Feature()
	binding, feature, _, err := w.FeatureScope(p)
	if err != nil || !ok || command != p.original || binding != spec.Binding || feature.Operation != kernel.SSOSAMLSigninOperation() {
		return identity.ForbiddenError{}
	}
	return ctx.Err()
}

type samlJITMembershipAdmission struct{}

func (samlJITMembershipAdmission) Check(ctx context.Context) error { return ctx.Err() }

func (a samlJITMembershipAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	if err := a.Check(ctx); err != nil {
		return nil, err
	}
	if generation == 0 {
		return nil, identity.ForbiddenError{}
	}
	return binary.BigEndian.AppendUint64(nil, generation), nil
}

func (p *samlJITMembershipOwner) GenerateFeaturePreparation(ctx context.Context, command identity.Command, generation uint64) ([]byte, error) {
	if err := p.ValidateFeaturePreparation(command, p.declaration); err != nil {
		return nil, err
	}
	return (samlJITMembershipAdmission{}).Generate(ctx, generation)
}

func (p *samlJITMembershipOwner) RestoreFeaturePreparation(ctx context.Context, command identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if ctx.Err() != nil || command != p.original || generation == 0 || len(wire) != 8 || binary.BigEndian.Uint64(wire) != generation {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	return command, p.declaration, nil
}

func (p *samlJITMembershipOwner) PrepareFeatureAdmission(ctx context.Context, command identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if err := p.ValidateFeaturePreparation(command, p.declaration); err != nil {
		return nil, err
	}
	return samlJITMembershipAdmission{}, ctx.Err()
}

func (p *samlJITMembershipOwner) RestoreFeatureAdmission(ctx context.Context, command identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, command, generation, wire); err != nil {
		return nil, err
	}
	return samlJITMembershipAdmission{}, nil
}

func (p *samlJITMembershipOwner) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	p.applyCalls++
	p.retained = w
	if _, err := p.domain.Apply(ctx, w, p, command, p.intent); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.created = true
	if err := p.repository.ApplySAMLProviderJITMembership(ctx, w, p, command, p.membership); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.joined = true
	return identity.FeatureReceipt{Operation: kernel.SSOSAMLSigninOperation(), BeforeVersion: 1, AfterVersion: 2}, nil
}

var errSAMLJITAfterMembership = errors.New("controlled failure after original-Work membership")

func (p *samlJITMembershipOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if _, err := w.SSOSAMLJITUser(ctx, p, command); err != nil {
		return err
	}
	account := p.intent.Account.Account
	scope, err := organizationpg.OrganizationAuthorityScope(account.TenantID, metadataOrganization, account.UserID)
	if err != nil {
		return err
	}
	rows, err := w.Query(ctx, samlJITMembershipStateSQL, string(account.TenantID), string(account.UserID), string(metadataOrganization), scope.PolicyNamespace, string(scope.SubjectID))
	if err != nil {
		return err
	}
	defer rows.Close()
	var users, accounts, identifiers, credentials, members, authorities, version, memberCount, owners int
	var exact bool
	if !rows.Next() || rows.Scan(&users, &accounts, &identifiers, &credentials, &members, &authorities, &version, &memberCount, &owners, &exact) != nil || rows.Next() || rows.Err() != nil ||
		users != 1 || accounts != 1 || identifiers != 1 || credentials != 1 || members != 1 || authorities != 1 || version != int(p.membership.ExpectedOrganizationVersion()) || memberCount != version || owners != 1 || !exact {
		return identity.ForbiddenError{}
	}
	p.final = true
	if p.failAfterMembership {
		return errSAMLJITAfterMembership
	}
	return nil
}

const samlJITMembershipStateSQL = `SELECT
 (SELECT count(*) FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity.accounts WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$3 AND user_id=$2),
 (SELECT count(*) FROM public.authorization_subject_authorities WHERE tenant_id=$1 AND policy_namespace=$4 AND subject_id=$5),
 version::integer,member_count::integer,owner_count::integer,
 EXISTS(SELECT 1 FROM identity.users WHERE tenant_id=$1 AND user_id=$2 AND status='active' AND version=1)
 AND EXISTS(SELECT 1 FROM identity.accounts WHERE tenant_id=$1 AND user_id=$2 AND linked AND version=1 AND social_link_version=1)
 AND EXISTS(SELECT 1 FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND verified AND version=1)
 AND EXISTS(SELECT 1 FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND enabled AND version=1)
 AND EXISTS(SELECT 1 FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$3 AND user_id=$2 AND role='member' AND state='active' AND version=1 AND authorization_version=1)
 AND EXISTS(SELECT 1 FROM public.authorization_subject_authorities WHERE tenant_id=$1 AND policy_namespace=$4 AND subject_id=$5 AND version=1)
 FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$3 AND state='active' AND credential_version=1`

func samlJITMembershipHistory(t *testing.T, f *orgFixture) {
	t.Helper()
	tenants := []identity.TenantID{"org-test-saml-jit"}
	base := kernel.StatusMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.DirectoryAuthorityMigrationSource{Base: kernel.MigrationSource{}, Version: 10, GlobalAuthorityID: "organization-tests", TenantIDs: tenants}, Version: 11}, Version: 12}
	old, err := base.Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	account := kernel.AccountMigrationSource{Base: base, Version: 1300}
	admission := kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: account, Version: 1301}, Version: 1302}
	counter := kernel.CounterPreparationMigrationSource{Base: admission, Version: 1303}
	start := kernel.SSOOIDCPreparationErasureMigrationSource{Base: counter, Version: 1304}
	oidc := kernel.SSOOIDCCallbackPreparationErasureMigrationSource{Base: start, Version: 1305}
	saml := kernel.SSOSAMLCallbackPreparationErasureMigrationSource{Base: oidc, Version: 1306}
	retirement := kernel.IdentifierMutationMigrationSource{Base: saml, Version: 1307}
	normalization := kernel.IdentifierNormalizationMigrationSource{Base: retirement, Version: 1308}
	history, err := (kernel.SSOOIDCSubjectAvailabilityMigrationSource{Base: normalization, Version: 1309}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history[len(old):] {
		if _, err := f.pool.Raw().Exec(f.ctx, step.UpSQL()); err != nil {
			t.Fatal("existing Kernel SAML creation history", err)
		}
	}
	// Retain individual migration boundaries: the published capability history
	// includes an explicit nontransactional concurrent-index step.
	files := capabilitypg.Migrations()
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		contents, err := fs.ReadFile(files, entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(f.ctx, strings.Split(string(contents), "-- +migrations Down")[0]); err != nil {
			t.Fatal("existing native one-use capability history", entry.Name(), err)
		}
	}
}

func samlJITMembershipCommand(t *testing.T, f *orgFixture, directory *kernel.Repository, p *samlJITMembershipOwner) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	account := p.intent.Account.Account
	current, err := p.repository.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: account.TenantID, OrganizationID: metadataOrganization})
	if err != nil {
		t.Fatal(err)
	}
	p.membership, err = organizationpg.NewProviderJITMembership(organizationpg.ProviderJITMembershipInput{Owner: current, UserID: account.UserID, MaximumMembers: 100, MaximumPerUser: 100})
	if err != nil {
		t.Fatal(err)
	}
	fields, err := kernel.SSOSAMLSigninAccountFields(p.intent.Account)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := kernel.SSOSAMLJITIntentField(p.intent)
	if err != nil {
		t.Fatal(err)
	}
	member, err := p.membership.Field()
	if err != nil {
		t.Fatal(err)
	}
	fields = append(fields, intent, member)
	id, start := commandID(t), commandID(t)
	op := kernel.SSOSAMLSigninOperation()
	binding := identity.CommandBinding{CommandID: id, TenantID: account.TenantID, ActorID: "native-saml-service", ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: "original-saml-jit-flow", RecordID: string(start), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "saml-jit", PolicyVersion: 1, CorrelationID: string(id)}
	p.original, err = identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, audits, outbox, p, capabilitypg.NewParticipant()})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x61}}})
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: "identity.sso.login", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "sso_login_transaction", ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(id), "aggregate.type": "sso_login_transaction", "aggregate.id": binding.RecordID, "aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, "sso_login_transaction", seed)
	if err != nil {
		t.Fatal(err)
	}
	proof := kernel.CapabilityPlan{CapabilityID: string(id), Purpose: "identity.sso.saml-acs", ReplayKeyVersion: 1, ReplayDigest: sha256.Sum256([]byte(id)), ProofFingerprint: [32]byte{7}, ExpiresAt: time.Now().UTC().Add(time.Minute).Truncate(time.Second), MaxUses: 1}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, string(binding.TenantID), string(proof.Purpose), proof.ReplayKeyVersion, proof.ReplayDigest[:], proof.CapabilityID, proof.ProofFingerprint[:], proof.ExpiresAt, proof.MaxUses); err != nil {
		t.Fatal(err)
	}
	p.declaration = kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "sso_login_transaction", Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, Capability: &proof, Lifecycle: &kernel.LifecyclePlan{EventType: "session.created.v1", BeforeVersion: 1, AfterVersion: 2}, Audits: []kernel.AuditPlan{{EventType: "identity.sso.login", SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}}
	plan, err := coordinator.PrepareFeaturePreparationPlan(p.original, p.declaration)
	if err != nil {
		t.Fatal("existing registered SAML callback preparation", err)
	}
	return coordinator, plan
}

func TestSAMLProviderJITMembershipSharesOriginalWork(t *testing.T) {
	const tenant identity.TenantID = "org-test-saml-jit"
	f := newOrgFixtureWithIdentities(t, []identity.TenantID{tenant}, []identity.UserID{"owner"}, organizationpg.CredentialAuthorityMigrationSource{Version: 305})
	f.create(t, string(tenant))
	samlJITMembershipHistory(t, f)
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := kernel.NewSSOSAMLJITDomain(directory, kernel.SSOSAMLJITDomainConfig{ComparisonProfile: "canonical-email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {11}}})
	if err != nil {
		t.Fatal(err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, laterFailure := range []bool{false, true} {
		mode := "commit"
		if laterFailure {
			mode = "later-failure"
		}
		t.Run(mode, func(t *testing.T) {
			user, intent := samlJITIntent(tenant, mode)
			owner := &samlJITMembershipOwner{domain: domain, repository: repository, intent: intent, failAfterMembership: laterFailure}
			coordinator, plan := samlJITMembershipCommand(t, f, directory, owner)
			before := int(owner.membership.ExpectedOrganizationVersion() - 1)
			result, err := coordinator.ExecutePreparedFeature(f.ctx, owner.original, plan)
			if !owner.created || !owner.joined || !owner.final || owner.applyCalls != 1 {
				t.Fatal("actual SAML receipt and membership did not reach later commit fence", result.Outcome, err)
			}
			if laterFailure {
				if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("later failure did not roll back original Work", result.Outcome, err)
				}
			} else {
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("ordinary membership did not commit with actual SAML creation", result.Outcome, err)
				}
				replayed, err := coordinator.ExecutePreparedFeature(f.ctx, owner.original, plan)
				if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || owner.applyCalls != 1 {
					t.Fatal("original replay repeated creation or membership", replayed.Outcome, err)
				}
			}
			if err := repository.ApplySAMLProviderJITMembership(f.ctx, owner.retained, owner, owner.original, owner.membership); err == nil {
				t.Fatal("returned Work retained membership authority")
			}
			scope, err := organizationpg.OrganizationAuthorityScope(tenant, metadataOrganization, user)
			if err != nil {
				t.Fatal(err)
			}
			var users, accounts, identifiers, credentials, members, authorities, version, memberCount, owners int
			var exact bool
			if err := f.pool.Raw().QueryRow(f.ctx, samlJITMembershipStateSQL, string(tenant), string(user), string(metadataOrganization), scope.PolicyNamespace, string(scope.SubjectID)).Scan(&users, &accounts, &identifiers, &credentials, &members, &authorities, &version, &memberCount, &owners, &exact); err != nil {
				t.Fatal(err)
			}
			want := 1
			if laterFailure {
				want = 0
			}
			if users != want || accounts != want || identifiers != want || credentials != want || members != want || authorities != want || version != before+want || memberCount != before+want || owners != 1 || exact != !laterFailure {
				t.Fatal("identity/membership/authority/org successor are not atomic", users, accounts, identifiers, credentials, members, authorities, version, memberCount, owners)
			}
		})
	}
}

// samlJITIntent is the SAML JIT intent for a fresh user named after mode.
func samlJITIntent(tenant identity.TenantID, mode string) (identity.UserID, kernel.SSOSAMLJITIntent) {
	user := identity.UserID("saml-jit-" + mode)
	account := kernel.ProviderAccountAdmission{Account: identity.Account{ID: identity.AccountID("saml-account-" + mode), TenantID: tenant, UserID: user, Provider: "sso.saml.v1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Issuer: "urn:example:saml:idp", Subject: "saml-subject-" + mode, Version: 1}, SocialLinkVersion: 1, Credential: kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: identity.CredentialID("saml-ref-" + mode), TenantID: tenant, UserID: user, Kind: identity.CredentialProvider, Owner: "sso", Version: 1}, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1}}
	intent := kernel.SSOSAMLJITIntent{Account: account, Email: identity.Identifier{ID: identity.IdentifierID("saml-email-" + mode), UserID: user, Kind: identity.IdentifierEmail, CanonicalValue: mode + "@enterprise.example", DisplayValue: mode + "@enterprise.example", Verified: true, Version: 1, NormalizationProfile: "canonical-email", NormalizationVersion: 1}, ComparisonProfile: "canonical-email-v1", JITPolicyVersion: 1, MembershipPolicyVersion: 1, ValidUntil: time.Now().UTC().Add(15 * time.Second).Truncate(time.Microsecond)}
	return user, intent
}
