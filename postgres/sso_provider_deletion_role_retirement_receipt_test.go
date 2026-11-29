package postgres

import (
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
)

func TestSSOProviderDeletionRoleRetirementReceiptRejectsInvalidHandles(t *testing.T) {
	var repository *Repository
	scope := roleRetirementScope()
	if _, err := repository.RetireSSOProviderRoleLinksWithReceipt(t.Context(), kernel.Work{}, nil, identity.Command{}, scope, organization.CredentialAuthorityObservation{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil repository accepted", err)
	}
	if receipt, found, err := repository.ObserveSSOProviderRoleRetirementReceipt(t.Context(), "AgICAgICAgICAgICAgICAg", scope); !errors.Is(err, organization.ErrInvalidInput) || found || receipt != (SSOProviderDeletionRoleRetirementReceipt{}) {
		t.Fatal("nil repository disclosed receipt", receipt, found, err)
	}
	if checkpoint, found, err := repository.ObserveSSOProviderRoleRetirementCheckpoint(t.Context(), scope); !errors.Is(err, organization.ErrInvalidInput) || found || checkpoint != (SSOProviderDeletionRoleRetirementCheckpoint{}) {
		t.Fatal("nil repository disclosed checkpoint", checkpoint, found, err)
	}
	if receipt, found, err := repository.ObserveSSOProviderRoleRetirementTerminalReceipt(t.Context(), scope); !errors.Is(err, organization.ErrInvalidInput) || found || receipt != (SSOProviderDeletionRoleRetirementReceipt{}) {
		t.Fatal("nil repository disclosed terminal receipt", receipt, found, err)
	}
	if receipt, found, err := repository.ObserveSSOProviderRoleRetirementTerminalReceiptInWork(t.Context(), kernel.Work{}, nil, identity.Command{}, scope); !errors.Is(err, organization.ErrInvalidInput) || found || receipt != (SSOProviderDeletionRoleRetirementReceipt{}) {
		t.Fatal("invalid Work disclosed terminal receipt", receipt, found, err)
	}
	if status, err := repository.RecoverSSOProviderRoleRetirementReceipt(t.Context(), kernel.RecoveryWork{}, nil, scope); !errors.Is(err, organization.ErrInvalidInput) || status != kernel.RecoveryUnknown {
		t.Fatal("invalid recovery classified command", status, err)
	}
}

func TestSSOProviderDeletionRoleRetirementReceiptMigration(t *testing.T) {
	for _, version := range []migrations.Version{0, math.MaxInt64 + 1} {
		if steps, err := (SSOProviderDeletionRoleRetirementReceiptMigrationSource{Version: version}).Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
			t.Fatal("invalid migration accepted", err)
		}
	}
	source := SSOProviderDeletionRoleRetirementReceiptMigrationSource{Version: 883}
	if steps, err := source.Load(nil); !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
		t.Fatal("nil context accepted", err)
	}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 1 || steps[0].Version() != 883 || steps[0].DownSQL() != "" || steps[0].TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("forward optional migration unavailable", steps, err)
	}
}

func TestSSOProviderDeletionRoleRetirementTerminalReceiptKeepsOriginalBatchRevision(t *testing.T) {
	raw := []byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	scope := roleRetirementScope()
	receipt, found, err := terminalRoleRetirementReceipt(scope, raw, "4", "5", 0)
	if err != nil || !found || receipt.Scope.ExpectedRevision != 4 || scope.ExpectedRevision != 0 || receipt.Result.Revision != 5 || !receipt.Result.Exhausted || receipt.Result.Retired != 0 {
		t.Fatal("terminal proof lost original batch", receipt, found, err)
	}
	for _, tc := range []struct {
		expected, revision string
		retired            int16
	}{{"0", "1", 64}, {"4", "6", 1}, {"18446744073709551615", "1", 1}, {"4", "5", -1}} {
		if receipt, found, err := terminalRoleRetirementReceipt(scope, raw, tc.expected, tc.revision, tc.retired); err == nil || found || receipt != (SSOProviderDeletionRoleRetirementReceipt{}) {
			t.Fatal("invalid terminal row disclosed", receipt, found, err)
		}
	}
}
