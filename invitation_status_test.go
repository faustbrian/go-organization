package organization_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/delivery"
	organization "github.com/faustbrian/go-organization"
)

type invitationStatusRepository struct {
	invitationPolicyRepository
	query organization.InvitationQuery
	calls int
}

func (r *invitationStatusRepository) ListInvitations(_ context.Context, q organization.InvitationQuery) (organization.InvitationPage, error) {
	r.query, r.calls = q, r.calls+1
	return r.page, nil
}

func invitationStatusFixture(t *testing.T) (*organization.InvitationService, organization.InvitationReadRequest, *invitationStatusRepository, *policyClock) {
	t.Helper()
	base, auth, at, owner, _ := policyFixture(t)
	i := organization.InvitationDelivery{Invitation: organization.Invitation{ID: "invitation-a", OrganizationID: "org", TenantID: "tenant-a", RecipientUserID: "target", RecipientIdentifierID: "recipient-email", RecipientIdentifierVersion: 1, CreatedBy: "actor", Role: organization.RoleMember, Status: organization.InvitationPending, Version: 1, ExpiresAt: at.Now().Add(time.Hour)}, EffectID: delivery.IntentID("organization-invitation-effect"), State: delivery.StateQueued}
	r := &invitationStatusRepository{invitationPolicyRepository: invitationPolicyRepository{snapshot: organization.InvitationSnapshot{Organization: owner.view.Organization, Actor: owner.view.Actor, Record: i}, page: organization.InvitationPage{Organization: owner.view.Organization, Actor: owner.view.Actor, Invitations: []organization.InvitationDelivery{i}, NextCursor: i.Invitation.ID}}}
	s, err := organization.NewInvitationService(base, r, invitationCrypto(t, at), organization.InvitationConfig{Audience: "organization-invitation", Lifetime: 48 * time.Hour, MaximumPending: 100})
	if err != nil {
		t.Fatal(err)
	}
	return s, organization.InvitationReadRequest{Authentication: auth, OrganizationID: "org", Limit: 1, CorrelationID: "status-list"}, r, at
}

func TestInvitationStatusListBindsCanonicalFilterAndContinuation(t *testing.T) {
	s, request, repository, at := invitationStatusFixture(t)
	request.Statuses = []organization.InvitationStatus{organization.InvitationRejected, organization.InvitationPending}
	page, err := s.List(t.Context(), request)
	if err != nil || len(page.Invitations) != 1 || !reflect.DeepEqual(repository.query.Statuses, []organization.InvitationStatus{organization.InvitationPending, organization.InvitationRejected}) || !repository.query.StatusAt.Equal(at.Now()) {
		t.Fatal("status selection was not copied/canonicalized into the original primary read", err)
	}
	if !strings.HasPrefix(string(page.NextCursor), "invitation-status-v1.") || page.NextCursor == repository.page.NextCursor {
		t.Fatal("selected status page returned an unbound raw invitation cursor")
	}
	if !reflect.DeepEqual(request.Statuses, []organization.InvitationStatus{organization.InvitationRejected, organization.InvitationPending}) {
		t.Fatal("canonical status selection mutated the caller's borrowed slice")
	}
	cursor := page.NextCursor
	for _, variant := range []string{"different-status", "removed-filter", "different-organization"} {
		changed := request
		changed.Cursor = cursor
		switch variant {
		case "different-status":
			changed.Statuses = []organization.InvitationStatus{organization.InvitationPending}
		case "removed-filter":
			changed.Statuses = nil
		case "different-organization":
			changed.OrganizationID = "other"
		}
		before := repository.calls
		if out, err := s.List(t.Context(), changed); !errors.Is(err, organization.ErrInvalidInput) || len(out.Invitations) != 0 || repository.calls != before {
			t.Fatal("continuation crossed its original filter/organization", variant, err)
		}
	}
	repository.page.Invitations[0].Invitation.ID = "invitation-b"
	repository.page.NextCursor = ""
	request.Cursor = cursor
	request.Statuses = []organization.InvitationStatus{organization.InvitationPending, organization.InvitationRejected}
	if page, err := s.List(t.Context(), request); err != nil || len(page.Invitations) != 1 || repository.query.Cursor != "invitation-a" || page.NextCursor != "" {
		t.Fatal("same status set could not resume in native invitation-ID order", err)
	}
}

func TestInvitationStatusListRejectsInvalidSelectionBeforePrimaryRead(t *testing.T) {
	for _, statuses := range [][]organization.InvitationStatus{{0}, {6}, {organization.InvitationPending, organization.InvitationPending}, {1, 2, 3, 4, 5, 1}} {
		s, request, repository, _ := invitationStatusFixture(t)
		request.Statuses = statuses
		if out, err := s.List(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) || len(out.Invitations) != 0 || repository.calls != 0 {
			t.Fatal("invalid status selection reached primary metadata", err)
		}
	}
}

func TestInvitationStatusListCatalogPageBoundPreservesLegacyLimit(t *testing.T) {
	s, request, repository, _ := invitationStatusFixture(t)
	repository.page.NextCursor = ""
	request.Statuses = []organization.InvitationStatus{organization.InvitationPending}
	request.Limit = 200
	if page, err := s.List(t.Context(), request); err != nil || len(page.Invitations) != 1 || repository.query.Limit != 200 {
		t.Fatal("catalog status selection could not request its maximum page", err)
	}
	for _, variant := range []struct {
		statuses []organization.InvitationStatus
		limit    uint32
	}{{request.Statuses, 201}, {nil, 200}} {
		request.Statuses, request.Limit = variant.statuses, variant.limit
		before := repository.calls
		if page, err := s.List(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) || len(page.Invitations) != 0 || repository.calls != before {
			t.Fatal("selected or legacy page escaped its original bound", err)
		}
	}
}

func TestInvitationStatusListProjectsNaturalExpiryAndRejectsWrongStatusPage(t *testing.T) {
	s, request, repository, at := invitationStatusFixture(t)
	request.Statuses = []organization.InvitationStatus{organization.InvitationExpired}
	repository.page.NextCursor = ""
	repository.page.Invitations[0].Invitation.ExpiresAt = at.Now()
	page, err := s.List(t.Context(), request)
	if err != nil || len(page.Invitations) != 1 || page.Invitations[0].Invitation.Status != organization.InvitationExpired || page.Invitations[0].Invitation.Version != 1 {
		t.Fatal("exclusive natural expiry was not projected without a terminal mutation", err)
	}
	repository.page.Invitations[0].Invitation.ExpiresAt = at.Now().Add(time.Hour)
	if out, err := s.List(t.Context(), request); !errors.Is(err, organization.ErrUnavailable) || len(out.Invitations) != 0 {
		t.Fatal("repository page outside the selected status filter was disclosed", err)
	}
}

func TestInvitationStatusListLeavesLegacyNilFilterAndCursorUnchanged(t *testing.T) {
	s, request, repository, _ := invitationStatusFixture(t)
	page, err := s.List(t.Context(), request)
	if err != nil || page.NextCursor != "invitation-a" || len(repository.query.Statuses) != 0 || !repository.query.StatusAt.IsZero() {
		t.Fatal("legacy unfiltered invitation pagination changed", err)
	}
}

func TestInvitationStatusSelectionCannotBeAppliedToGet(t *testing.T) {
	s, request, _, _ := invitationStatusFixture(t)
	request.ID, request.Limit = "invitation-a", 0
	request.Statuses = []organization.InvitationStatus{organization.InvitationPending}
	if _, err := s.Get(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("single-invitation read silently ignored list-only status selection", err)
	}
}

func TestInvitationStatusListLegacyCursorPrefixRemainsRawWhenNotLocator(t *testing.T) {
	s, request, repository, _ := invitationStatusFixture(t)
	request.Cursor = "invitation-status-v1.legacy-id"
	repository.page.Invitations[0].Invitation.ID = "zz-invitation"
	repository.page.NextCursor = "zz-invitation"
	page, err := s.List(t.Context(), request)
	if err != nil || repository.query.Cursor != request.Cursor || page.NextCursor != "zz-invitation" {
		t.Fatal("an unrelated legacy raw invitation ID was interpreted as a filtered locator", err)
	}
}
