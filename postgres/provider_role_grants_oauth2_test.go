package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// This freezes ordinary synthetic account metadata only. It does not create
// registered Work, provider proof, an account link or a native commit fixture.
func oauth2RoleGrantMetadata(t *testing.T, oauth2 bool) (identity.Command, organization.ProviderRoleGrantScope) {
	t.Helper()
	scope := organization.ProviderRoleGrantScope{TenantID: "tenant", OrganizationID: "organization", UserID: "member", ProviderID: "enterprise"}
	account := kernel.ProviderAccountAdmission{
		Account: identity.Account{ID: "account", TenantID: scope.TenantID, UserID: scope.UserID,
			Provider: "selected-enterprise-provider", Issuer: "https://issuer.example", Subject: "member-subject", Version: 5},
		SocialLinkVersion: 7,
		Credential: kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: "provider-ref", TenantID: scope.TenantID, UserID: scope.UserID,
			Kind: identity.CredentialProvider, Owner: "sso", Version: 11}, UserAuthorityVersion: 13, IdentifierAuthorityVersion: 17, CredentialAuthorityVersion: 19},
	}
	op := kernel.SSOOAuth2SigninOperation()
	fields, err := kernel.SSOOAuth2SigninAccountFields(account)
	if !oauth2 {
		op = identity.FeatureOperation{Owner: "sso/oidc", OperationID: "identity.sso.oidc-callback", SchemaID: "sso-enterprise-oidc-callback-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
		fields, err = kernel.SSOOIDCSigninAccountFields(account)
	}
	if err != nil {
		t.Fatal(err)
	}
	callback, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	start, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: callback, TenantID: scope.TenantID, AnonymousFlowID: "original-flow", ActorID: "native-sso-service", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "sso", PolicyVersion: 1, RecordID: string(start), CorrelationID: "oauth2-role-grant-metadata"}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}
	command, err := identity.NewFeaturePreAuthCommand(spec, auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	return command, scope
}

func TestOAuth2ProviderRoleGrantSelectsItsOriginalAccountMetadata(t *testing.T) {
	command, scope := oauth2RoleGrantMetadata(t, true)
	if err := validateOAuth2ProviderRoleGrantAccount(command, scope); err != nil {
		t.Fatal("original OAuth2 member metadata rejected", err)
	}
	for _, target := range []organization.ProviderRoleGrantScope{
		{TenantID: "other", OrganizationID: scope.OrganizationID, UserID: scope.UserID, ProviderID: scope.ProviderID},
		{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, UserID: "other", ProviderID: scope.ProviderID},
	} {
		var denied identity.ForbiddenError
		if err := validateOAuth2ProviderRoleGrantAccount(command, target); !errors.As(err, &denied) {
			t.Fatal("different current member metadata selected", err)
		}
	}
	oidc, _ := oauth2RoleGrantMetadata(t, false)
	var denied identity.ForbiddenError
	if err := validateOAuth2ProviderRoleGrantAccount(oidc, scope); !errors.As(err, &denied) {
		t.Fatal("OIDC metadata was selected as OAuth2", err)
	}
}

func TestOAuth2ProviderRoleGrantMetadataCannotReplaceRegisteredWork(t *testing.T) {
	command, scope := oauth2RoleGrantMetadata(t, true)
	var invalid identity.InvalidInputError
	if err := requireOAuth2ProviderRoleGrantAccount(context.Background(), kernel.Work{}, nil, command, scope); !errors.As(err, &invalid) {
		t.Fatal("metadata alone substituted for the native account fence", err)
	}
	var repository *Repository
	var denied identity.ForbiddenError
	if err := repository.ApplyOAuth2ProviderRoleGrantUpdate(context.Background(), kernel.Work{}, nil, command, ProviderRoleGrantUpdate{}); !errors.As(err, &denied) {
		t.Fatal("missing repository/update admitted a replacement", err)
	}
}
