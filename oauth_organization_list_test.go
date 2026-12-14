package organization_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// Synthetic observations exercise core selection, not genuine OAuth issuance
// or the native linked-provider credential and known-empty factor authority.
func oauthOrganizationListFixture(t *testing.T, change func(*session.SessionSpec)) (*organization.OAuthReader, organization.OAuthListOrganizationsRequest, *policyClock, *oauthReadSessionOwner, *policyOwner, *recordingPolicy) {
	t.Helper()
	service, read, clock, sessions, owner, policy := oauthReadFixture(t, change)
	for _, id := range []organization.ID{"a", "b", "c"} {
		org, member := owner.view.Organization, owner.view.Actor
		org.ID, org.Slug, org.Name = id, string(id), "Organization "+string(id)
		member.OrganizationID = id
		owner.organizations = append(owner.organizations, organization.OrganizationListEntry{Organization: org, Member: member})
	}
	request := organization.OAuthListOrganizationsRequest{TenantID: read.TenantID, Credential: read.Credential, Limit: 1, CorrelationID: "oauth-self-list"}
	return service, request, clock, sessions, owner, policy
}

func TestOAuthListOrganizationsUsesExactCookieCurrentSelfAndVisibleCursor(t *testing.T) {
	service, request, _, sessions, owner, policy := oauthOrganizationListFixture(t, nil)
	denyMiddle := true
	policy.beforeReturn = func() {
		policy.outcome = authorization.Allow
		if denyMiddle && policy.last.Request.Resource.ID == "b" {
			policy.outcome = authorization.Deny
		}
	}
	first, err := service.ListOrganizations(t.Context(), request)
	if err != nil || len(first.Organizations) != 1 || first.Organizations[0].ID != "a" || first.NextCursor == "" {
		t.Fatal("first visible self page", err)
	}
	spec, err := sessions.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	if sessions.reads != 2 || sessions.lookup.TenantID != request.TenantID || len(sessions.lookup.Digests) != 1 || sessions.lookup.Digests[0] != spec.Lookup {
		t.Fatal("listing did not revalidate the original cookie credential")
	}
	if owner.listQuery.TenantID != request.TenantID || owner.listQuery.ActorID != "actor" || owner.listQuery.MaximumRows != 100 || owner.writes != 0 || policy.last.Request.Action != authorization.Action(organization.ListOrganizations) {
		t.Fatal("current self, bounded scan, read-only or exact list policy contract changed")
	}
	request.Cursor = first.NextCursor
	denyMiddle = false
	newlyVisible, err := service.ListOrganizations(t.Context(), request)
	if err != nil || len(newlyVisible.Organizations) != 1 || newlyVisible.Organizations[0].ID != "b" || newlyVisible.NextCursor == "" {
		t.Fatal("cursor skipped a previously hidden organization", err)
	}
	denyMiddle = true
	second, err := service.ListOrganizations(t.Context(), request)
	if err != nil || len(second.Organizations) != 1 || second.Organizations[0].ID != "c" || second.NextCursor != "" {
		t.Fatal("visible continuation", err)
	}
	first.Organizations[0].Name = "caller mutation"
	if owner.organizations[0].Organization.Name == "caller mutation" {
		t.Fatal("result aliases storage")
	}
}

func TestOAuthListOrganizationsWithholdsLateWithdrawal(t *testing.T) {
	for _, variant := range []string{"revoked-session", "credential-authority", "factor-authority", "profile-change", "membership", "organization-epoch", "policy", "original-freshness", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			service, request, clock, sessions, owner, policy := oauthOrganizationListFixture(t, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			policy.beforeReturn = func() {
				switch variant {
				case "revoked-session":
					sessions.observation.Active = false
				case "credential-authority", "factor-authority":
					vector, err := sessions.observation.Current.Bindings()
					if err != nil {
						t.Fatal(err)
					}
					if variant == "credential-authority" {
						vector.Credential.Version++
					} else {
						vector.Factor.Binding.Version++
					}
					sessions.observation.Current, err = session.NewAuthoritySnapshot(vector)
					if err != nil {
						t.Fatal(err)
					}
				case "profile-change":
					spec, err := sessions.observation.Session.Bindings()
					if err != nil {
						t.Fatal(err)
					}
					spec.Authentication.Proof.Method = "password"
					sessions.observation.Session, err = session.NewSession(spec)
					if err != nil {
						t.Fatal(err)
					}
				case "membership":
					owner.organizations[0].Member.Active = false
				case "organization-epoch":
					owner.organizations[0].Organization.Version++
				case "policy":
					if policy.calls > 3 {
						policy.outcome = authorization.Deny
					}
				case "canceled":
					cancel()
				}
			}
			if variant == "original-freshness" {
				owner.beforeListReturn = func() {
					if owner.listReads == 2 {
						clock.now = clock.now.Add(20 * time.Second)
					}
				}
			}
			want := organization.ErrForbidden
			if variant == "canceled" {
				want = context.Canceled
			}
			got, err := service.ListOrganizations(ctx, request)
			if !errors.Is(err, want) || len(got.Organizations) != 0 || got.NextCursor != "" || owner.writes != 0 {
				t.Fatal("late withdrawal disclosed a page", err)
			}
		})
	}
}

func TestOAuthListOrganizationsRejectsInvalidAdmissionBeforeStorage(t *testing.T) {
	for _, variant := range []string{"bearer", "empty-credential", "empty-tenant", "foreign-tenant", "limit-zero", "limit-over", "cursor", "correlation", "canceled", "owner-outage"} {
		t.Run(variant, func(t *testing.T) {
			service, request, _, sessions, owner, policy := oauthOrganizationListFixture(t, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := organization.ErrInvalidInput
			switch variant {
			case "bearer":
				token, err := session.NewToken(32)
				if err != nil {
					t.Fatal(err)
				}
				request.Credential, err = session.NewCredential(session.CredentialBearer, token)
				if err != nil {
					t.Fatal(err)
				}
				want = organization.ErrForbidden
			case "empty-credential":
				request.Credential = session.Credential{}
				want = organization.ErrForbidden
			case "empty-tenant":
				request.TenantID = ""
			case "foreign-tenant":
				request.TenantID = "tenant-b"
				want = organization.ErrForbidden
			case "limit-zero":
				request.Limit = 0
			case "limit-over":
				request.Limit = 201
			case "cursor":
				request.Cursor = "invalid"
			case "correlation":
				request.CorrelationID = ""
			case "canceled":
				cancel()
				want = context.Canceled
			case "owner-outage":
				sessions.err = session.ErrUnavailable
				want = organization.ErrUnavailable
			}
			got, err := service.ListOrganizations(ctx, request)
			if !errors.Is(err, want) || len(got.Organizations) != 0 || got.NextCursor != "" || owner.listReads != 0 || owner.writes != 0 || policy.calls != 0 {
				t.Fatal("invalid admission reached organization storage or policy", err)
			}
			if (variant == "bearer" || variant == "empty-credential") && sessions.reads != 0 {
				t.Fatal("non-cookie credential reached session authority")
			}
		})
	}
	var zero *organization.OAuthReader
	if _, err := zero.ListOrganizations(t.Context(), organization.OAuthListOrganizationsRequest{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil reader admitted listing", err)
	}
	service, request, _, _, _, _ := oauthOrganizationListFixture(t, nil)
	if _, err := service.ListOrganizations(nil, request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context admitted listing", err)
	}
}

func TestOAuthListOrganizationsRejectsUnselectedAuthenticationProfiles(t *testing.T) {
	for _, variant := range []string{"password", "passkey", "enterprise-oidc", "enterprise-oauth2", "stronger-assurance", "wrong-purpose", "missing-factor-fence", "passkey-bound", "organization-bound"} {
		t.Run(variant, func(t *testing.T) {
			service, request, _, _, owner, policy := oauthOrganizationListFixture(t, func(spec *session.SessionSpec) {
				vector, err := spec.Authority.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				switch variant {
				case "password":
					spec.Authentication.Proof.Method = "password"
				case "passkey":
					spec.Authentication.Proof.Method = "passkey"
				case "enterprise-oidc":
					spec.Authentication.Proof.Method = "sso-oidc"
				case "enterprise-oauth2":
					spec.Authentication.Proof.Method = "sso-oauth2"
				case "stronger-assurance":
					spec.Authentication.Proof.Assurance = authentication.AssurancePhishingResistant
				case "wrong-purpose":
					spec.Authentication.Proof.Purpose = "different-purpose"
				case "missing-factor-fence":
					vector.Factor = session.OptionalAuthorityBinding{}
				case "passkey-bound":
					vector.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey/rp/actor", Version: 1}}
				case "organization-bound":
					vector.ActiveOrganizationID = "org"
					vector.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization/org", Version: 7}}
				}
				spec.Authority, err = session.NewAuthoritySnapshot(vector)
				if err != nil {
					t.Fatal(err)
				}
			})
			got, err := service.ListOrganizations(t.Context(), request)
			if !errors.Is(err, organization.ErrForbidden) || len(got.Organizations) != 0 || got.NextCursor != "" || owner.listReads != 0 || owner.writes != 0 || policy.calls != 0 {
				t.Fatal("unselected profile reached organization storage or policy", err)
			}
		})
	}
}

func TestOAuthListOrganizationsRejectsForeignSubjectCursor(t *testing.T) {
	service, request, _, sessions, owner, _ := oauthOrganizationListFixture(t, nil)
	page, err := service.ListOrganizations(t.Context(), request)
	if err != nil || page.NextCursor == "" {
		t.Fatal("initial self page", err)
	}
	spec, err := sessions.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	spec.UserID, spec.Authentication.Proof.Subject = "other-actor", "other-actor"
	sessions.observation.Session, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	request.Cursor = page.NextCursor
	reads := owner.listReads
	got, err := service.ListOrganizations(t.Context(), request)
	if !errors.Is(err, organization.ErrInvalidInput) || len(got.Organizations) != 0 || got.NextCursor != "" || owner.listReads != reads {
		t.Fatal("foreign subject cursor reached storage", err)
	}
}

func TestOAuthListOrganizationsDoesNotFallbackFromCompletedMFAOrPasskey(t *testing.T) {
	for _, variant := range []string{"password-mfa", "passkey"} {
		t.Run(variant, func(t *testing.T) {
			service, request, _, sessions, owner, policy := oauthOrganizationListFixture(t, nil)
			if variant == "password-mfa" {
				_, other, _, _, _, mfa := mfaOrganizationListFixture(t)
				request.Credential = other.Credential
				sessions.observation = mfa.observation
			} else {
				_, other, _, passkey, _, _ := passkeyReadFixture(t, nil, false)
				request.Credential = other.Credential
				sessions.observation = passkey.observation
			}
			got, err := service.ListOrganizations(t.Context(), request)
			if !errors.Is(err, organization.ErrForbidden) || len(got.Organizations) != 0 || got.NextCursor != "" || owner.listReads != 0 || owner.writes != 0 || policy.calls != 0 {
				t.Fatal("another completed profile fell back to OAuth listing", err)
			}
		})
	}
}

func TestOAuthListOrganizationsRequestRedactsCredentialScope(t *testing.T) {
	r := organization.OAuthListOrganizationsRequest{TenantID: "private-scope-marker", Cursor: "private-scope-marker", CorrelationID: "private-scope-marker"}
	if strings.Contains(fmt.Sprintf("%+v", r), "private-scope-marker") {
		t.Fatal("formatting disclosed credential scope")
	}
	if _, err := json.Marshal(r); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("serialization accepted runtime authority", err)
	}
	if _, err := r.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("text serialization accepted runtime authority", err)
	}
}
