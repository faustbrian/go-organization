//go:build integration

package postgres_test

import (
	"strings"
	"testing"

	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
)

// The invitation delivery index builds concurrently over the installed
// invitation history and serves the organization's send and resend effects.
func TestInvitationDeliveryIndexServesOrganizationInvitationEffects(t *testing.T) {
	history, err := (deliverypg.MigrationSource{Base: organizationpg.MigrationSource{Version: 300}, Version: 301, WorkerVersion: 302, PolicyVersion: 303, KeyedVersion: 304, StateVersion: 305}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f := newOrgFixture(t, migrationList(history[1:]), organizationpg.InvitationMigrationSource{Version: 400},
		organizationpg.InvitationCancellationMigrationSource{Version: 401}, organizationpg.InvitationRejectionMigrationSource{Version: 402},
		organizationpg.InvitationExpiryMigrationSource{Version: 403}, organizationpg.InvitationResendMigrationSource{Version: 404},
		organizationpg.InvitationDeliveryIndexMigrationSource{Version: 405})
	var valid bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT indisvalid AND indisready AND indpred IS NOT NULL AND indnatts=2 FROM pg_catalog.pg_index
 WHERE indexrelid=pg_catalog.to_regclass('organization.organization_command_effects_invitation_delivery') AND indrelid='organization.command_effects'::regclass`).Scan(&valid); err != nil || !valid {
		t.Fatal("the invitation delivery index is absent or invalid", err)
	}
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err := tx.Exec(f.ctx, `SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(f.ctx, `EXPLAIN (FORMAT TEXT) SELECT command_id FROM organization.command_effects
 WHERE tenant_id='tenant' AND organization_id='organization' AND operation IN ('identity.organization.invitation-send','identity.organization.invitation.resend')`)
	if err != nil {
		t.Fatal(err)
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if plan := strings.Join(lines, "\n"); !strings.Contains(plan, "organization_command_effects_invitation_delivery") {
		t.Fatal("the organization's invitation effects are not read through the index", plan)
	}
}
