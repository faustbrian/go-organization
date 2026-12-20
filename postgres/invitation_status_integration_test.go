//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	database "github.com/faustbrian/go-postgres"
	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

// Controlled storage establishes the real predicate and delivery composition,
// not authentication. The separate Reference consumer owns genuine admission.
func invitationStatusRepositoryFixture(t *testing.T, traced ...pgx.QueryTracer) (*orgFixture, *organizationpg.InvitationRepository, organization.ID, time.Time) {
	t.Helper()
	history, err := (deliverypg.MigrationSource{Base: organizationpg.MigrationSource{Version: 300}, Version: 301, WorkerVersion: 302, PolicyVersion: 303, KeyedVersion: 304, StateVersion: 305}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f := newOrgFixture(t, migrationList(history[1:]), organizationpg.InvitationMigrationSource{Version: 400},
		organizationpg.InvitationCancellationMigrationSource{Version: 401}, organizationpg.InvitationRejectionMigrationSource{Version: 402},
		organizationpg.InvitationExpiryMigrationSource{Version: 403}, organizationpg.InvitationResendMigrationSource{Version: 404})
	p := f.create(t, "org-test-basic")
	if out, err := f.service.Execute(f.ctx, p); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create native status-list organization", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES('org-test-basic','member','recipient-email','email','recipient@example.invalid',true,true,1,2,1,clock_timestamp())`); err != nil {
		t.Fatal(err)
	}
	pool := f.pool
	if len(traced) != 0 {
		if len(traced) != 1 {
			t.Fatal("ambiguous status fixture trace")
		}
		pool, err = database.Connect(f.ctx, database.Config{DSN: f.dsn, MaxConns: 3, Configure: func(config *database.PoolConfig) error {
			config.ConnConfig.Database, config.ConnConfig.Tracer = f.database, traced[0]
			return nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := pool.Close(ctx); err != nil {
				t.Error("owned status trace pool cleanup", err)
			}
		})
	}
	provider, err := keyring.New(map[string][]byte{"invitation-envelope": bytes.Repeat([]byte{0x64}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := secretenvelope.NewService(provider)
	if err != nil {
		t.Fatal(err)
	}
	status, err := deliverypg.NewEnqueueService(f.ctx, pool, deliverypg.EnqueueConfig{Custody: deliverypg.ContributorConfig{Deployment: "organization-invitation", CurrentDigestKeyVersion: 1, RetainedDigestKeys: map[uint32][32]byte{1: {0x62}}, ActiveEnvelopeKeyID: "invitation-envelope", PreparationTimeout: time.Second, ProviderProfiles: map[uint64]deliverypg.ProviderProfile{1: {Provider: "capture", PolicyVersion: 1}}}, Coordinator: kernel.CoordinatorConfig{MaximumDuration: 3 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {0x63}}}, PolicyID: "organization", PolicyVersion: 1, AuditRetentionVersion: 1, Timeout: 4 * time.Second, NamespaceKey: [32]byte{0x65}, Policies: map[uint64]delivery.Config{1: delivery.DefaultConfig()}, StateTracking: true}, envelope, fixturePolicy{}, []delivery.Template{{ID: "metadata", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "metadata fixture", ContentType: "text/plain", MaxRenderedBytes: 128}})
	if err != nil {
		t.Fatal("compose actual delivery status owner", err)
	}
	base, err := organizationpg.NewRepository(pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	repository, err := organizationpg.NewInvitationRepository(base, status, organizationpg.InvitationRepositoryConfig{DeliveryPolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().UTC().Truncate(time.Second)
	caller := authorization.DecisionContext{PolicyRevision: 1, CorrelationID: "status-list", Request: authorization.Request{Tenant: "org-test-basic", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "owner"}, Action: "identity.delivery.enqueue", Resource: authorization.Resource{Type: "identity.user", ID: "member"}, Environment: authorization.Environment{Time: cutoff}}}
	binding := identity.CommandBinding{CommandID: commandID(t), TenantID: "org-test-basic", UserID: "member", ActorID: "owner", ActorKind: authorization.SubjectUser, OperationID: deliverypg.EnqueueOperation().OperationID, PolicyID: "organization", PolicyVersion: 1, SchemaID: deliverypg.EnqueueOperation().SchemaID, SchemaVersion: 1, CorrelationID: "status-list"}
	queued, err := status.Enqueue(f.ctx, deliverypg.EnqueueCommandRequest{Binding: binding, ActorScope: caller, IdentifierID: "recipient-email", ProviderConfigVersion: 1, ExpiresAt: cutoff.Add(time.Hour), Message: delivery.Message{Purpose: "organization-metadata", Channel: delivery.ChannelEmail, TemplateID: "metadata", TemplateVersion: 1, LocaleChain: []string{"en"}}, IdempotencyKey: string(binding.CommandID)})
	if err != nil || !queued.Queued {
		t.Fatal("queue actual delivery metadata", err)
	}
	const org = organization.ID("01ARZ3NDEKTSV4RRFFQ69G5FAV")
	for _, row := range []struct{ id, state string }{{"invitation-a-accepted", "accepted"}, {"invitation-b-cancelled", "cancelled"}, {"invitation-c-natural-expiry", "pending"}, {"invitation-d-expired", "expired"}, {"invitation-e-pending", "pending"}, {"invitation-f-rejected", "rejected"}, {"invitation-g-pending", "pending"}} {
		version, expires := 2, cutoff.Add(time.Hour)
		var accepted, cancelled, rejected, expired any
		terminal := cutoff.Add(-30 * time.Minute)
		switch row.state {
		case "pending":
			version = 1
			if row.id == "invitation-c-natural-expiry" {
				expires = cutoff
			}
		case "accepted":
			accepted = terminal
		case "cancelled":
			cancelled = terminal
		case "rejected":
			rejected = terminal
		case "expired":
			expired = terminal
		}
		_, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.invitations(tenant_id,organization_id,invitation_id,recipient_user_id,recipient_identifier_id,recipient_identifier_version,created_by,role,state,version,created_at,expires_at,accepted_at,cancelled_at,rejected_at,expired_at,expiry_reason,delivery_effect_id)
 VALUES('org-test-basic',$1,$2,'member','recipient-email',1,'owner','member',$3,$4::numeric,$5,$6,$7,$8,$9,$10,CASE WHEN $3='expired' THEN 'status-fixture' END,$11)`, string(org), row.id, row.state, version, cutoff.Add(-time.Hour), expires, accepted, cancelled, rejected, expired, string(queued.IntentID))
		if err != nil {
			t.Fatal("install controlled lifecycle partition", err)
		}
	}
	return f, repository, org, cutoff
}

func TestInvitationStatusRepositoryFiltersBeforeKeysetLimit(t *testing.T) {
	f, repository, org, cutoff := invitationStatusRepositoryFixture(t)
	t.Run("filtered-page-bound", func(t *testing.T) {
		q := organization.InvitationQuery{Operation: organization.InvitationList, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: org, Statuses: []organization.InvitationStatus{organization.InvitationPending}, StatusAt: cutoff, Limit: 200}
		page, err := repository.ListInvitations(f.ctx, q)
		if err != nil || len(page.Invitations) != 2 || page.NextCursor != "" {
			t.Fatal("native selected page rejected the catalog maximum", err)
		}
		q.Limit = 201
		if page, err := repository.ListInvitations(f.ctx, q); !errors.Is(err, organization.ErrInvalidInput) || len(page.Invitations) != 0 {
			t.Fatal("native selected page accepted an excessive limit", err)
		}
		q.Limit, q.Statuses, q.StatusAt = 200, nil, time.Time{}
		if page, err := repository.ListInvitations(f.ctx, q); !errors.Is(err, organization.ErrInvalidInput) || len(page.Invitations) != 0 {
			t.Fatal("native legacy page limit changed", err)
		}
	})
	for _, tc := range []struct {
		name     string
		statuses []organization.InvitationStatus
		want     []organization.ID
	}{
		{"pending", []organization.InvitationStatus{organization.InvitationPending}, []organization.ID{"invitation-e-pending", "invitation-g-pending"}},
		{"accepted", []organization.InvitationStatus{organization.InvitationAccepted}, []organization.ID{"invitation-a-accepted"}},
		{"expired", []organization.InvitationStatus{organization.InvitationExpired}, []organization.ID{"invitation-c-natural-expiry", "invitation-d-expired"}},
		{"cancelled", []organization.InvitationStatus{organization.InvitationCancelled}, []organization.ID{"invitation-b-cancelled"}},
		{"rejected", []organization.InvitationStatus{organization.InvitationRejected}, []organization.ID{"invitation-f-rejected"}},
		{"pending-or-expired", []organization.InvitationStatus{organization.InvitationExpired, organization.InvitationPending}, []organization.ID{"invitation-c-natural-expiry", "invitation-d-expired", "invitation-e-pending", "invitation-g-pending"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := organization.InvitationQuery{Operation: organization.InvitationList, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: org, Statuses: tc.statuses, StatusAt: cutoff, Limit: 1}
			var got []organization.ID
			for range 8 {
				page, err := repository.ListInvitations(f.ctx, q)
				if err != nil || len(page.Invitations) > 1 {
					t.Fatal("bounded native filtered page", err)
				}
				for _, item := range page.Invitations {
					got = append(got, item.Invitation.ID)
				}
				if page.NextCursor == "" {
					break
				}
				q.Cursor = page.NextCursor
			}
			if !sort.SliceIsSorted(got, func(i, j int) bool { return got[i] < got[j] }) || !reflect.DeepEqual(got, tc.want) {
				t.Fatal("status predicate did not precede the native keyset limit")
			}
		})
	}
	for _, actor := range []string{"member", "outsider"} {
		out, err := repository.ListInvitations(f.ctx, organization.InvitationQuery{Operation: organization.InvitationList, TenantID: "org-test-basic", ActorID: identity.UserID(actor), OrganizationID: org, Statuses: []organization.InvitationStatus{organization.InvitationPending}, StatusAt: cutoff, Limit: 1})
		if err == nil || len(out.Invitations) != 0 {
			t.Fatal("nonowner obtained a native filtered page")
		}
	}
	var state string
	var version uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,version FROM organization.invitations WHERE tenant_id='org-test-basic' AND invitation_id='invitation-c-natural-expiry'`).Scan(&state, &version); err != nil || state != "pending" || version != 1 {
		t.Fatal("natural expiry listing mutated invitation lifecycle", err)
	}
}
