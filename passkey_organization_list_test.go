package organization_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// Synthetic session evidence exercises defensive admission only. Native
// passkey issuance and current RP/mapping/factor authority need consumer proof.
func passkeyOrganizationListFixture(t *testing.T) (*organization.PasskeyReader, organization.PasskeyListOrganizationsRequest, *policyClock, *policyReader, *policyOwner, *recordingPolicy) {
	t.Helper()
	service, read, clock, sessions, owner, policy := passkeyReadFixture(t, nil, false)
	for _, id := range []organization.ID{"a", "b", "c"} {
		org, member := owner.view.Organization, owner.view.Actor
		org.ID, org.Slug, org.Name = id, string(id), "Organization "+string(id)
		member.OrganizationID = id
		owner.organizations = append(owner.organizations, organization.OrganizationListEntry{Organization: org, Member: member})
	}
	request := organization.PasskeyListOrganizationsRequest{TenantID: read.TenantID, Credential: read.Credential, Limit: 1, CorrelationID: "passkey-self-list"}
	return service, request, clock, sessions, owner, policy
}

func TestPasskeyListOrganizationsUsesCurrentSelfAndVisibleCursor(t *testing.T) {
	service, request, _, _, owner, policy := passkeyOrganizationListFixture(t)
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

func TestPasskeyListOrganizationsWithholdsLateWithdrawal(t *testing.T) {
	for _, variant := range []string{"revoked-session", "passkey-authority", "factor-authority", "profile-change", "membership", "organization-epoch", "policy", "original-freshness", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			service, request, clock, sessions, owner, policy := passkeyOrganizationListFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			policy.beforeReturn = func() {
				switch variant {
				case "revoked-session":
					sessions.observation.Active = false
				case "passkey-authority", "factor-authority":
					vector, _ := sessions.observation.Current.Bindings()
					if variant == "passkey-authority" {
						vector.Passkey.Binding.Version++
					} else {
						vector.Factor.Binding.Version++
					}
					sessions.observation.Current, _ = session.NewAuthoritySnapshot(vector)
				case "profile-change":
					spec, err := sessions.observation.Session.Bindings()
					if err != nil {
						t.Fatal(err)
					}
					spec.Authentication.Proof.Purpose = "different-purpose"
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

func TestPasskeyListOrganizationsRejectsInvalidAndUnselectedAdmission(t *testing.T) {
	for _, variant := range []string{"bearer", "empty-credential", "tenant", "limit-zero", "limit-over", "cursor", "correlation", "password", "missing-passkey", "missing-factor-fence", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			service, request, _, sessions, owner, _ := passkeyOrganizationListFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := organization.ErrInvalidInput
			switch variant {
			case "bearer":
				token, _ := session.NewToken(32)
				request.Credential, _ = session.NewCredential(session.CredentialBearer, token)
				want = organization.ErrForbidden
			case "empty-credential":
				request.Credential = session.Credential{}
				want = organization.ErrForbidden
			case "tenant":
				request.TenantID = ""
			case "limit-zero":
				request.Limit = 0
			case "limit-over":
				request.Limit = 201
			case "cursor":
				request.Cursor = "invalid"
			case "correlation":
				request.CorrelationID = ""
			case "password", "missing-passkey", "missing-factor-fence":
				spec, err := sessions.observation.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				vector, _ := spec.Authority.Bindings()
				switch variant {
				case "password":
					spec.Authentication.Proof.Method = "password"
				case "missing-passkey":
					vector.Passkey = session.OptionalAuthorityBinding{}
				case "missing-factor-fence":
					vector.Factor = session.OptionalAuthorityBinding{}
				}
				spec.Authority, _ = session.NewAuthoritySnapshot(vector)
				sessions.observation.Current = spec.Authority
				sessions.observation.Session, err = session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
				want = organization.ErrForbidden
			case "canceled":
				cancel()
				want = context.Canceled
			}
			got, err := service.ListOrganizations(ctx, request)
			if !errors.Is(err, want) || len(got.Organizations) != 0 || got.NextCursor != "" || owner.listReads != 0 || owner.writes != 0 {
				t.Fatal("invalid admission reached organization storage", err)
			}
		})
	}
	var zero *organization.PasskeyReader
	if _, err := zero.ListOrganizations(t.Context(), organization.PasskeyListOrganizationsRequest{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil reader admitted listing", err)
	}
	service, request, _, _, _, _ := passkeyOrganizationListFixture(t)
	if _, err := service.ListOrganizations(nil, request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context admitted listing", err)
	}
}

func TestPasskeyListOrganizationsRejectsForeignSubjectCursor(t *testing.T) {
	service, request, _, sessions, owner, _ := passkeyOrganizationListFixture(t)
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

func TestPasskeyListOrganizationsDoesNotFallbackFromCompletedMFA(t *testing.T) {
	service, read, _, _, owner, policy := passkeyReadFixture(t, nil, true)
	request := organization.PasskeyListOrganizationsRequest{TenantID: read.TenantID, Credential: read.Credential, Limit: 1, CorrelationID: "passkey-self-list"}
	got, err := service.ListOrganizations(t.Context(), request)
	if !errors.Is(err, organization.ErrForbidden) || len(got.Organizations) != 0 || got.NextCursor != "" || owner.listReads != 0 || owner.writes != 0 || policy.calls != 0 {
		t.Fatal("completed MFA fell back to passkey-only listing", err)
	}
}

func TestPasskeyListOrganizationsRequestRedactsCredentialScope(t *testing.T) {
	r := organization.PasskeyListOrganizationsRequest{TenantID: "private-scope-marker", Cursor: "private-scope-marker", CorrelationID: "private-scope-marker"}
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
