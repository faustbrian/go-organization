package credentialauthority

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

type providerDeletionAuthorityAPI interface {
	RequireCredentialAuthority(context.Context, kernel.Work, kernel.FeatureExecutionContributor, organization.CredentialAuthorityObservation) error
	RequireProviderDeletionAuthority(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command, organization.CredentialAuthorityObservation) error
}

var _ providerDeletionAuthorityAPI = (*Repository)(nil)

type providerDeletionAuthorityProfile struct {
	binding      identity.CommandBinding
	registration kernel.FeatureRegistration
	lifecycle    kernel.LifecyclePlan
	command      identity.Command
	observation  organization.CredentialAuthorityObservation
}

func providerDeletionAuthorityFixture(t *testing.T) providerDeletionAuthorityProfile {
	t.Helper()
	op := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider.delete", SchemaID: "sso-provider-delete-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "member", ActorID: "member", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, PolicyID: "sso-policy", PolicyVersion: 1, SchemaID: op.SchemaID, SchemaVersion: 1, CorrelationID: "delete-provider", RecordID: "provider"}
	c, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "organization"}}}})
	if err != nil {
		t.Fatal("provider deletion command", err)
	}
	now := time.Now().UTC()
	return providerDeletionAuthorityProfile{
		binding: b, registration: kernel.FeatureRegistration{Operation: op, Contributor: kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.providers", Version: 1}},
		lifecycle: kernel.LifecyclePlan{EventType: "enterprise_provider.deletion_requested.v1", EventIndex: 4, BeforeVersion: 3, AfterVersion: 4}, command: c,
		observation: organization.CredentialAuthorityObservation{TenantID: b.TenantID, OrganizationID: "organization", Version: 7, CredentialVersion: 2, Actor: organization.Member{TenantID: b.TenantID, OrganizationID: "organization", UserID: "member", Role: organization.RoleOwner, Active: true, Version: 5, AuthorizationVersion: 6}, ReadStartedAt: now, VerifiedAt: now, ValidUntil: now.Add(20 * time.Second)},
	}
}

func (p *providerDeletionAuthorityProfile) changeCommand(t *testing.T, change func(*identity.FeatureCommandSpec)) {
	t.Helper()
	spec, ok := p.command.Feature()
	if !ok {
		t.Fatal("fixture command lost its feature")
	}
	change(&spec)
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal("changed command fixture", err)
	}
	p.command = command
}

// This exercises the bounded runtime scope/SQL selector, not PostgreSQL locking
// or invocation admission; those require the native same-Work integration.
func TestProviderDeletionAuthoritySelectsWriteCompatibleOwnerFence(t *testing.T) {
	p := providerDeletionAuthorityFixture(t)
	query, err := credentialAuthorityOrganizationQuery(p.binding, p.registration, p.lifecycle, &p.command, p.observation)
	if err != nil || !strings.HasSuffix(query, "FOR NO KEY UPDATE") || !strings.HasPrefix(query, "SELECT version::text,credential_version::text\nFROM organization.organizations") {
		t.Fatal("exact provider deletion must select the write-compatible organization read", err)
	}
	if strings.Contains(query, "UPDATE organization") || strings.Contains(query, ";") {
		t.Fatal("authority fence must not mutate organization state")
	}
}

func TestProviderDeletionAuthorityRejectsOtherProfilesAndIntent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*providerDeletionAuthorityProfile)
	}{
		{"foreign tenant", func(p *providerDeletionAuthorityProfile) { p.binding.TenantID = "foreign" }},
		{"owner only", func(p *providerDeletionAuthorityProfile) { p.observation.Actor = organization.Member{} }},
		{"foreign member", func(p *providerDeletionAuthorityProfile) { p.binding.ActorID = "other" }},
		{"service actor", func(p *providerDeletionAuthorityProfile) { p.binding.ActorKind = authorization.SubjectServiceAccount }},
		{"api key actor", func(p *providerDeletionAuthorityProfile) { p.binding.ActorKind = authorization.SubjectAPIKey }},
		{"operation owner", func(p *providerDeletionAuthorityProfile) { p.registration.Operation.Owner = "identity/sso" }},
		{"operation", func(p *providerDeletionAuthorityProfile) {
			p.registration.Operation.OperationID = "identity.sso.provider.disable"
		}},
		{"schema", func(p *providerDeletionAuthorityProfile) {
			p.registration.Operation.SchemaID = "sso-provider-delete-v2"
		}},
		{"schema version", func(p *providerDeletionAuthorityProfile) { p.registration.Operation.SchemaVersion = 2 }},
		{"record omitted", func(p *providerDeletionAuthorityProfile) {
			p.registration.Operation.RecordRequirement = identity.FeatureRecordOmitted
		}},
		{"anonymous subject", func(p *providerDeletionAuthorityProfile) {
			p.registration.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		}},
		{"import policy", func(p *providerDeletionAuthorityProfile) {
			p.registration.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport
		}},
		{"unchanged policy", func(p *providerDeletionAuthorityProfile) {
			p.registration.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		}},
		{"contributor owner", func(p *providerDeletionAuthorityProfile) { p.registration.Contributor.Owner = "identity/sso/postgres" }},
		{"contributor contract", func(p *providerDeletionAuthorityProfile) {
			p.registration.Contributor.ContractID = "identity.sso.other"
		}},
		{"contributor version", func(p *providerDeletionAuthorityProfile) { p.registration.Contributor.Version = 2 }},
		{"no provider record", func(p *providerDeletionAuthorityProfile) { p.binding.RecordID = "" }},
		{"other provider record", func(p *providerDeletionAuthorityProfile) { p.binding.RecordID = "other-provider" }},
		{"other target user", func(p *providerDeletionAuthorityProfile) { p.binding.UserID = "other-member" }},
		{"other requested event", func(p *providerDeletionAuthorityProfile) { p.lifecycle.EventType = "enterprise_provider.disabled.v1" }},
		{"creation", func(p *providerDeletionAuthorityProfile) { p.lifecycle.BeforeVersion, p.lifecycle.AfterVersion = 0, 1 }},
		{"unchanged", func(p *providerDeletionAuthorityProfile) { p.lifecycle.AfterVersion = p.lifecycle.BeforeVersion }},
		{"jump", func(p *providerDeletionAuthorityProfile) { p.lifecycle.AfterVersion++ }},
		{"overflow", func(p *providerDeletionAuthorityProfile) {
			p.lifecycle.BeforeVersion, p.lifecycle.AfterVersion = ^uint64(0), 0
		}},
		{"zero command", func(p *providerDeletionAuthorityProfile) { p.command = identity.Command{} }},
		{"wrong organization", func(p *providerDeletionAuthorityProfile) {
			p.changeCommand(t, func(s *identity.FeatureCommandSpec) { s.Fields[0].Value.Text = "other-organization" })
		}},
		{"missing organization", func(p *providerDeletionAuthorityProfile) {
			p.changeCommand(t, func(s *identity.FeatureCommandSpec) { s.Fields = nil })
		}},
		{"organization bytes", func(p *providerDeletionAuthorityProfile) {
			p.changeCommand(t, func(s *identity.FeatureCommandSpec) {
				s.Fields[0].Value = identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte("organization")}
			})
		}},
		{"command record differs", func(p *providerDeletionAuthorityProfile) {
			p.changeCommand(t, func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "other-provider" })
		}},
		{"command operation differs", func(p *providerDeletionAuthorityProfile) {
			p.changeCommand(t, func(s *identity.FeatureCommandSpec) { s.Operation.Owner = "identity/sso" })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := providerDeletionAuthorityFixture(t)
			tc.change(&p)
			query, err := credentialAuthorityOrganizationQuery(p.binding, p.registration, p.lifecycle, &p.command, p.observation)
			var denied identity.ForbiddenError
			if !errors.As(err, &denied) || query != "" {
				t.Fatal("non-delete scope selected organization locking", err)
			}
		})
	}
}

func TestProviderDeletionAuthorityPreservesOrdinaryShareScope(t *testing.T) {
	p := providerDeletionAuthorityFixture(t)
	p.registration = kernel.FeatureRegistration{}
	p.lifecycle = kernel.LifecyclePlan{}
	for _, ownerOnly := range []bool{false, true} {
		if ownerOnly {
			p.observation.Actor = organization.Member{}
			p.binding.ActorID, p.binding.ActorKind = "service", authorization.SubjectServiceAccount
		}
		query, err := credentialAuthorityOrganizationQuery(p.binding, p.registration, p.lifecycle, nil, p.observation)
		if err != nil || !strings.HasSuffix(query, "FOR SHARE") {
			t.Fatal("ordinary exact-member and owner-only reads must retain SHARE and their existing open feature scope", err)
		}
	}
}

func TestProviderDeletionAuthorityUninitializedRepository(t *testing.T) {
	for _, repository := range []*Repository{nil, {}} {
		if err := repository.RequireProviderDeletionAuthority(t.Context(), kernel.Work{}, nil, identity.Command{}, organization.CredentialAuthorityObservation{}); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("uninitialized repository accepted provider deletion authority", err)
		}
	}
}
