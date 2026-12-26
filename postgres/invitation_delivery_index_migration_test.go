package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

func TestInvitationDeliveryIndexMigrationIsOneConcurrentFixedBuild(t *testing.T) {
	history, err := (InvitationDeliveryIndexMigrationSource{Version: 360}).Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatal("invitation delivery index unavailable", err)
	}
	step := history[0]
	if step.Version() != 360 || step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" || strings.Count(step.UpSQL(), ";") != 1 ||
		!strings.Contains(step.UpSQL(), "CREATE INDEX CONCURRENTLY organization_command_effects_invitation_delivery") ||
		!strings.Contains(step.UpSQL(), "organization.command_effects(tenant_id,organization_id)") ||
		!strings.Contains(step.UpSQL(), "'identity.organization.invitation-send','identity.organization.invitation.resend'") {
		t.Fatal("the invitation delivery index is not one forward-only concurrent partial build", step.UpSQL())
	}
	other, err := (InvitationDeliveryIndexMigrationSource{Version: 9}).Load(t.Context())
	if err != nil || other[0].UpSQL() != step.UpSQL() || other[0].Name() != step.Name() {
		t.Fatal("the invitation delivery index body varies with its version", err)
	}
	if _, err := (InvitationDeliveryIndexMigrationSource{}).Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("a zero version was accepted", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (InvitationDeliveryIndexMigrationSource{Version: 360}).Load(stopped); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled source proceeded", err)
	}
}
