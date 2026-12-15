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

func magicLinkReadListFixture(t *testing.T) (*organization.MagicLinkReader, organization.MagicLinkListOrganizationsRequest, *policyClock, *oauthReadSessionOwner, *policyOwner, *recordingPolicy) {
	t.Helper()
	service, read, clock, sessions, owner, policy := magicLinkReadFixture(t, "")
	for _, id := range []organization.ID{"a", "b", "c"} {
		org, member := owner.view.Organization, owner.view.Actor
		org.ID, org.Slug, org.Name = id, string(id), "Organization "+string(id)
		member.OrganizationID = id
		owner.organizations = append(owner.organizations, organization.OrganizationListEntry{Organization: org, Member: member})
	}
	request := organization.MagicLinkListOrganizationsRequest{TenantID: read.TenantID, Credential: read.Credential, Limit: 1, CorrelationID: "magic-link-self-list"}
	return service, request, clock, sessions, owner, policy
}

func TestMagicLinkListOrganizationsUsesExactCookieCurrentSelfAndVisibleCursor(t *testing.T) {
	service, request, _, sessions, owner, policy := magicLinkReadListFixture(t)
	policy.beforeReturn = func() {
		policy.outcome = authorization.Allow
		if policy.last.Request.Resource.ID == "b" {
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
	second, err := service.ListOrganizations(t.Context(), request)
	if err != nil || len(second.Organizations) != 1 || second.Organizations[0].ID != "c" || second.NextCursor != "" {
		t.Fatal("visible continuation", err)
	}
	first.Organizations[0].Name = "caller mutation"
	if owner.organizations[0].Organization.Name == "caller mutation" {
		t.Fatal("result aliases storage")
	}
}

func TestMagicLinkListOrganizationsWithholdsLateWithdrawal(t *testing.T) {
	for _, variant := range []string{"revoked-session", "identifier-authority", "membership", "organization-epoch", "policy", "original-freshness", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			service, request, clock, sessions, owner, policy := magicLinkReadListFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			policy.beforeReturn = func() {
				switch variant {
				case "revoked-session":
					sessions.observation.Active = false
				case "identifier-authority":
					vector, _ := sessions.observation.Current.Bindings()
					vector.Identifier.Version++
					sessions.observation.Current, _ = session.NewAuthoritySnapshot(vector)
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

func TestMagicLinkListOrganizationsRejectsInvalidInputAndRedacts(t *testing.T) {
	service, request, _, _, _, _ := magicLinkReadListFixture(t)
	for _, variant := range []string{"nil-reader", "nil-context", "empty-tenant", "limit-zero", "limit-over", "cursor", "correlation"} {
		t.Run(variant, func(t *testing.T) {
			s, r, ctx := service, request, t.Context()
			switch variant {
			case "nil-reader":
				s = nil
			case "nil-context":
				ctx = nil
			case "empty-tenant":
				r.TenantID = ""
			case "limit-zero":
				r.Limit = 0
			case "limit-over":
				r.Limit = 201
			case "cursor":
				r.Cursor = "invalid"
			case "correlation":
				r.CorrelationID = ""
			}
			if _, err := s.ListOrganizations(ctx, r); !errors.Is(err, organization.ErrInvalidInput) {
				t.Fatal("invalid list input accepted", err)
			}
		})
	}
	if !strings.Contains(fmt.Sprintf("%#v", request), "redacted") {
		t.Fatal("formatted credential")
	}
	if _, err := json.Marshal(request); err == nil {
		t.Fatal("serialized credential")
	}
	if _, err := request.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("exported cookie as text", err)
	}
}
