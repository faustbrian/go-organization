package organization_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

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
	if page.NextCursor == "" || len(page.NextCursor) > 512 || page.NextCursor == repository.page.NextCursor {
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

func TestInvitationStatusListLegacyFramedIDRoundTripsUnchanged(t *testing.T) {
	const imported = organization.ID("invitation-status-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ")
	s, request, repository, _ := invitationStatusFixture(t)
	repository.page.Invitations[0].Invitation.ID, repository.page.NextCursor = imported, imported
	first, err := s.List(t.Context(), request)
	if err != nil || len(first.Invitations) != 1 || first.NextCursor != imported {
		t.Fatal("legal imported invitation ID did not return as a raw legacy continuation", err)
	}
	request.Cursor = first.NextCursor
	repository.page.Invitations[0].Invitation.ID, repository.page.NextCursor = "zz-invitation", ""
	second, err := s.List(t.Context(), request)
	if err != nil || len(second.Invitations) != 1 || second.Invitations[0].Invitation.ID != "zz-invitation" || repository.query.Cursor != imported || second.NextCursor != "" {
		t.Fatal("returned legal invitation ID was reinterpreted as a status locator", err)
	}
}

func TestInvitationStatusListRetainsPreviouslySelectedV1Cursor(t *testing.T) {
	s, request, repository, _ := invitationStatusFixture(t)
	request.Statuses = []organization.InvitationStatus{organization.InvitationPending}
	first, err := s.List(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	// Retain the published dot header independently of the current emitter.
	frame := strings.TrimPrefix(string(first.NextCursor), "invitation-status-v1.")
	frame = strings.TrimPrefix(frame, "invitation-status-v1: ")
	retained := organization.ID("invitation-status-v1." + frame)
	request.Cursor = retained
	repository.page.Invitations[0].Invitation.ID, repository.page.NextCursor = "invitation-b", ""
	if second, err := s.List(t.Context(), request); err != nil || len(second.Invitations) != 1 || repository.query.Cursor != "invitation-a" || second.NextCursor != "" {
		t.Fatal("previously emitted selected v1 cursor stopped resuming its exact scope", err)
	}
	request.Statuses = []organization.InvitationStatus{organization.InvitationExpired}
	before := repository.calls
	if page, err := s.List(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) || len(page.Invitations) != 0 || repository.calls != before {
		t.Fatal("retained selected v1 cursor crossed its original status scope", err)
	}
}

func FuzzInvitationStatusLegacyRawCursor(f *testing.F) {
	for _, cursor := range []string{"invitation-a", "invitation-status-v1.legacy-id", "invitation-status-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ", "imported-é"} {
		f.Add(cursor)
	}
	f.Fuzz(func(t *testing.T, cursor string) {
		if cursor == "" || len(cursor) > 128 || !utf8.ValidString(cursor) || strings.IndexFunc(cursor, func(r rune) bool { return r <= ' ' || r == 127 }) >= 0 {
			return
		}
		s, request, repository, _ := invitationStatusFixture(t)
		request.Cursor = organization.ID(cursor)
		repository.page.Invitations, repository.page.NextCursor = nil, ""
		page, err := s.List(t.Context(), request)
		if err != nil || len(page.Invitations) != 0 || repository.query.Cursor != request.Cursor || page.NextCursor != "" {
			t.Fatal("legal raw invitation cursor acquired selected-status semantics", err)
		}
	})
}
