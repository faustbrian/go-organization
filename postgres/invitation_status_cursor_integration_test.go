//go:build integration

package postgres_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestInvitationStatusNativeLegacyFramedIDRoundTrip(t *testing.T) {
	f, repository, org, _ := invitationStatusRepositoryFixture(t)
	const imported = organization.ID("invitation-status-v1.AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ")
	// Retain the fixture's real current recipient/delivery metadata. Only these
	// controlled invitation IDs change; this is storage proof, not issuance.
	for _, row := range []struct{ old, current string }{{"invitation-e-pending", string(imported)}, {"invitation-g-pending", "zz-invitation"}} {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.invitations SET invitation_id=$1 WHERE tenant_id='org-test-basic' AND invitation_id=$2`, row.current, row.old); err != nil {
			t.Fatal(err)
		}
	}
	baseRepository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	base, err := organization.NewService(f.sessions, baseRepository, fixturePolicy{}, f.configuration.Core)
	if err != nil {
		t.Fatal(err)
	}
	material := bytes.Repeat([]byte{0x73}, 32)
	signer, err := capability.NewHMACSHA256Signer("cursor-test", material)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(material)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := capability.NewKeySet([]capability.Key{{Issuer: "cursor-test", ID: "cursor-test", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := capability.NewService(capability.ServiceConfig{Issuer: "cursor-test", Signer: signer, Resolver: keys, Clock: time.Now, Limits: capability.DefaultLimits()})
	if err != nil {
		t.Fatal(err)
	}
	service, err := organization.NewInvitationService(base, repository, crypto, organization.InvitationConfig{Audience: "organization-invitation", Lifetime: 48 * time.Hour, MaximumPending: 100})
	if err != nil {
		t.Fatal(err)
	}
	request := organization.InvitationReadRequest{Authentication: f.auth("org-test-basic", "owner"), OrganizationID: org, Cursor: "invitation-r", Limit: 1, CorrelationID: "legacy-invitation-cursor"}
	first, err := service.List(f.ctx, request)
	if err != nil || len(first.Invitations) != 1 || first.Invitations[0].Invitation.ID != imported || first.NextCursor != imported {
		t.Fatal("native legacy page did not return the exact imported invitation cursor", err)
	}
	request.Cursor = first.NextCursor
	if second, err := service.List(f.ctx, request); err != nil || len(second.Invitations) != 1 || second.Invitations[0].Invitation.ID != "zz-invitation" || second.NextCursor != "" {
		t.Fatal("native returned invitation ID could not round trip to the next page", err)
	}
	request.Cursor, request.Statuses = "", []organization.InvitationStatus{organization.InvitationPending}
	selected, err := service.List(f.ctx, request)
	if err != nil || len(selected.Invitations) != 1 || selected.Invitations[0].Invitation.ID != imported || selected.NextCursor == "" || selected.NextCursor == imported || len(selected.NextCursor) > 512 {
		t.Fatal("native selected status cursor was unavailable or raw", err)
	}
	request.Cursor = selected.NextCursor
	if second, err := service.List(f.ctx, request); err != nil || len(second.Invitations) != 1 || second.Invitations[0].Invitation.ID != "zz-invitation" || second.NextCursor != "" {
		t.Fatal("native selected status continuation lost its original ID", err)
	}
	frame := strings.TrimPrefix(string(selected.NextCursor), "invitation-status-v1.")
	frame = strings.TrimPrefix(frame, "invitation-status-v1: ")
	request.Cursor = organization.ID("invitation-status-v1." + frame)
	if second, err := service.List(f.ctx, request); err != nil || len(second.Invitations) != 1 || second.Invitations[0].Invitation.ID != "zz-invitation" || second.NextCursor != "" {
		t.Fatal("native retained selected v1 cursor stopped resuming its original scope", err)
	}
	request.Statuses = []organization.InvitationStatus{organization.InvitationExpired}
	if page, err := service.List(f.ctx, request); !errors.Is(err, organization.ErrInvalidInput) || len(page.Invitations) != 0 {
		t.Fatal("native selected status locator crossed its original filter", err)
	}
}
