package organization_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

type invitationGetMineReader struct {
	invitationMineReader
}

func (r *invitationGetMineReader) ReadInvitationMine(_ context.Context, q organization.InvitationGetMineQuery) (organization.InvitationListMineSnapshot, error) {
	result := r.snapshot
	result.Invitations = nil
	for _, item := range r.snapshot.Invitations {
		if item.ID == q.ID {
			result.Invitations = append(result.Invitations, item)
		}
	}
	return result, nil
}

// Test the selected recipient's exact view against the already-authorized
// listing. This fixture establishes core projection/policy, not real sign-in.
func TestInvitationGetMineMatchesRecipientList(t *testing.T) {
	base, authentication, clock, owner, policy := policyFixture(t)
	owner.view.Actor = organization.Member{}
	repository := &invitationGetMineReader{invitationMineReader{snapshot: organization.InvitationListMineSnapshot{
		Recipient:                  identity.User{TenantID: authentication.TenantID, ID: "actor", Status: identity.StatusActive, Version: 1},
		IdentifierAuthorityVersion: 1,
		Identifiers:                []organization.InvitationRecipientIdentifier{{ID: "recipient-email", Version: 3}},
	}}}
	for _, id := range []organization.ID{"invitation-a", "invitation-b", "invitation-c"} {
		repository.snapshot.Invitations = append(repository.snapshot.Invitations, organization.Invitation{
			ID: id, OrganizationID: "org", TenantID: authentication.TenantID,
			RecipientUserID: "actor", RecipientIdentifierID: "recipient-email", RecipientIdentifierVersion: 3,
			CreatedBy: "owner", Role: organization.RoleMember, Status: organization.InvitationPending,
			Version: 1, ExpiresAt: clock.Now().Add(time.Hour),
		})
	}
	repository.snapshot.Invitations[1].ExpiresAt = clock.Now()
	service, err := organization.NewInvitationService(base, repository, invitationCrypto(t, clock), organization.InvitationConfig{
		Audience: "organization-invitation", Lifetime: 48 * time.Hour, MaximumPending: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	page, err := service.ListMine(t.Context(), organization.InvitationListMineRequest{Authentication: authentication, Limit: 3, CorrelationID: "mine-list"})
	if err != nil || len(page.Invitations) != 3 || page.Invitations[1].Status != organization.InvitationExpired {
		t.Fatal("existing recipient projection did not include exclusive expiry", err)
	}
	listDecision := policy.last.Request
	for _, listed := range page.Invitations {
		got, err := service.GetMine(t.Context(), organization.InvitationGetMineRequest{Authentication: authentication, ID: listed.ID, CorrelationID: "mine-detail"})
		if err != nil || got != listed {
			t.Fatal("exact detail must equal the existing safe list projection", err)
		}
		if !reflect.DeepEqual(policy.last.Request, listDecision) {
			t.Fatal("detail must use the existing self-list decision")
		}
	}
}
