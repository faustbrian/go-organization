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
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

type mfaInvitationMineRepository struct {
	invitationMineReader
	query      organization.InvitationListMineQuery
	reads      int
	beforeRead func()
}

func (r *mfaInvitationMineRepository) ReadInvitationsMine(ctx context.Context, q organization.InvitationListMineQuery) (organization.InvitationListMineSnapshot, error) {
	r.query, r.reads = q, r.reads+1
	if r.beforeRead != nil {
		r.beforeRead()
	}
	return r.invitationMineReader.ReadInvitationsMine(ctx, q)
}

// Reuse existing core session evidence only. Genuine completed password/MFA
// issuance and current-factor persistence are the separate native suite's scope.
func mfaInvitationMineFixture(t *testing.T) (*organization.InvitationService, organization.MFAPasswordInvitationListMineRequest, *policyClock, *mfaInvitationMineRepository, *recordingPolicy, *mfaOrganizationSessionReader, *policyOwner) {
	t.Helper()
	_, credential, clock, owner, policy, reader := mfaOrganizationListFixture(t)
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: clock,
		MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	// The recipient is not an organization member. Self invitation listing
	// must not borrow the organization reader or an organization role.
	owner.view.Actor = organization.Member{}
	base, err := organization.NewService(sessions, owner, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1,
		MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	repository := &mfaInvitationMineRepository{invitationMineReader: invitationMineReader{snapshot: organization.InvitationListMineSnapshot{
		Recipient: identity.User{TenantID: credential.TenantID, ID: "actor", Status: identity.StatusActive, Version: 1}, IdentifierAuthorityVersion: 1,
		Identifiers: []organization.InvitationRecipientIdentifier{{ID: "recipient-email", Version: 3}},
	}}}
	for n, status := range []organization.InvitationStatus{organization.InvitationPending, organization.InvitationAccepted, organization.InvitationCancelled, organization.InvitationPending} {
		version := uint64(1)
		if status != organization.InvitationPending {
			version = 2
		}
		invitation := organization.Invitation{ID: organization.ID(string(rune('a' + n))), OrganizationID: "org", TenantID: credential.TenantID,
			RecipientUserID: "actor", RecipientIdentifierID: "recipient-email", RecipientIdentifierVersion: 3, CreatedBy: "owner", Role: organization.RoleMember,
			Status: status, Version: version, ExpiresAt: clock.Now().Add(time.Hour)}
		if n == 3 {
			invitation.ExpiresAt = clock.Now()
		}
		repository.snapshot.Invitations = append(repository.snapshot.Invitations, invitation)
	}
	service, err := organization.NewInvitationService(base, repository, invitationCrypto(t, clock), organization.InvitationConfig{
		Audience: "organization-invitation", Lifetime: 48 * time.Hour, MaximumPending: 100})
	if err != nil {
		t.Fatal(err)
	}
	request := organization.MFAPasswordInvitationListMineRequest{TenantID: credential.TenantID, Credential: credential.Credential, Limit: 2, CorrelationID: "mfa-invitations-mine"}
	return service, request, clock, repository, policy, reader, owner
}

func TestMFAPasswordInvitationListMineKeepsSelfPageAndBearerCursor(t *testing.T) {
	s, request, _, repository, policy, sessions, owner := mfaInvitationMineFixture(t)
	first, err := s.ListMineMFAPassword(t.Context(), request)
	if err != nil || len(first.Invitations) != 2 || first.NextCursor == "" || first.Invitations[0].Status != organization.InvitationPending || first.Invitations[1].Status != organization.InvitationAccepted {
		t.Fatal("current MFA recipient without organization membership lost retained lifecycle page", err)
	}
	if repository.query.TenantID != request.TenantID || repository.query.RecipientID != "actor" || repository.query.Limit != request.Limit || sessions.reads != 2 || owner.reads != 0 || owner.writes != 0 ||
		policy.last.Request.Action != authorization.Action(organization.InvitationListMine) || policy.last.Request.Subject.ID != "actor" || policy.last.Request.Resource.Type != "identity.user" || policy.last.Request.Resource.ID != "actor" {
		t.Fatal("MFA listing changed current self scope, exact operation policy, or borrowed organization authority")
	}
	base, auth, clock, _, _ := policyFixture(t)
	bearer, err := organization.NewInvitationService(base, repository, invitationCrypto(t, clock), organization.InvitationConfig{Audience: "organization-invitation", Lifetime: 48 * time.Hour, MaximumPending: 100})
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := bearer.ListMine(t.Context(), organization.InvitationListMineRequest{Authentication: auth, Limit: request.Limit, CorrelationID: request.CorrelationID})
	if err != nil || legacy.NextCursor != first.NextCursor {
		t.Fatal("the incumbent bearer cursor framing changed", err)
	}
	request.Cursor = legacy.NextCursor
	second, err := s.ListMineMFAPassword(t.Context(), request)
	if err != nil || len(second.Invitations) != 2 || second.NextCursor != "" || second.Invitations[0].Status != organization.InvitationCancelled || second.Invitations[1].Status != organization.InvitationExpired {
		t.Fatal("same-recipient existing cursor lost retained or exclusively expired invitations", err)
	}
	first.Invitations[0].ID = "caller-change"
	if repository.snapshot.Invitations[0].ID != "a" {
		t.Fatal("returned invitations alias the current repository snapshot")
	}
}

func TestMFAPasswordInvitationListMineWithholdsCurrentWithdrawalAndOriginalExpiry(t *testing.T) {
	for _, variant := range []string{"recipient-version", "identifier-version", "identifier-authority", "session-revoked", "second-policy-denied", "original-expiry-after-final-read", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			s, request, clock, repository, policy, sessions, owner := mfaInvitationMineFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			policy.beforeReturn = func() {
				switch variant {
				case "recipient-version":
					repository.snapshot.Recipient.Version++
				case "identifier-version":
					repository.snapshot.Identifiers[0].Version++
				case "identifier-authority":
					repository.snapshot.IdentifierAuthorityVersion++
				case "session-revoked":
					sessions.observation.Active = false
				case "second-policy-denied":
					if policy.calls == 2 {
						policy.outcome = authorization.Deny
					}
				case "original-expiry-after-final-read":
					if policy.calls == 1 {
						clock.now = clock.now.Add(15 * time.Second)
						sessions.observation.ReadStartedAt = clock.Now()
						sessions.observation.ValidUntil = clock.Now().Add(20 * time.Second)
					}
				case "canceled":
					cancel()
				}
			}
			if variant == "original-expiry-after-final-read" {
				repository.beforeRead = func() {
					if repository.reads == 2 {
						clock.now = clock.now.Add(6 * time.Second)
					}
				}
			}
			want := organization.ErrForbidden
			if variant == "canceled" {
				want = context.Canceled
			}
			result, err := s.ListMineMFAPassword(ctx, request)
			if !errors.Is(err, want) || len(result.Invitations) != 0 || result.NextCursor != "" || owner.reads != 0 || owner.writes != 0 {
				t.Fatal("late current-authority withdrawal disclosed a partial recipient page", err)
			}
			if variant == "original-expiry-after-final-read" && (sessions.reads != 2 || repository.reads != 2 || policy.calls != 2) {
				t.Fatal("original expiry was not enforced after fresh MFA admission and the final recipient read")
			}
		})
	}
}

func TestMFAPasswordInvitationListMineRejectsNonCookieBeforeRecipientStorage(t *testing.T) {
	s, request, _, repository, _, _, _ := mfaInvitationMineFixture(t)
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	request.Credential, err = session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := s.ListMineMFAPassword(t.Context(), request); !errors.Is(err, organization.ErrForbidden) || len(result.Invitations) != 0 || result.NextCursor != "" || repository.reads != 0 {
		t.Fatal("a bearer credential entered the explicitly selected MFA-cookie recipient path", err)
	}
	var zero *organization.InvitationService
	if _, err := zero.ListMineMFAPassword(t.Context(), organization.MFAPasswordInvitationListMineRequest{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil invitation service admitted MFA listing", err)
	}
}

func TestMFAPasswordInvitationListMineRequestRedactsCredentialScope(t *testing.T) {
	r := organization.MFAPasswordInvitationListMineRequest{TenantID: "private-scope-marker", Cursor: "private-scope-marker", CorrelationID: "private-scope-marker"}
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
