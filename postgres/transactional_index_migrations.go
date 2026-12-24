package postgres

import (
	"context"
	"strings"

	migrations "github.com/faustbrian/go-migrations/v3"
)

// OperationLookupTransactionalMigrationSource explicitly selects a blocking,
// transactional build of OperationLookupMigrationSource's exact partial unique
// index. Use it instead of, never after or alongside, the concurrent source at
// the allocated version. Its distinct identity cannot adopt concurrent history.
// PostgreSQL blocks writes during this build: operators must select a bounded
// maintenance window and transaction/lock timeouts before applying it. This is
// suitable for atomic migration commands, not automatic runtime DML activation.
type OperationLookupTransactionalMigrationSource struct{ Version migrations.Version }

// Load preserves the native source's version/context validation and returns one
// detached forward-only transactional migration without IO or mutation.
func (s OperationLookupTransactionalMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := (OperationLookupMigrationSource{Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return transactionalIndexMigration(steps[0])
}

// InvitationRecipientIndexTransactionalMigrationSource explicitly selects a
// blocking, transactional build of InvitationRecipientIndexMigrationSource's
// exact recipient keyset index. Choose one source at the allocated version,
// never both variants or a replacement for already installed concurrent history.
// PostgreSQL blocks writes during this build; apply only in an explicit bounded
// operator window with transaction/lock timeouts, not automatic runtime DML.
type InvitationRecipientIndexTransactionalMigrationSource struct{ Version migrations.Version }

// Load preserves the native source's version/context validation and returns one
// detached forward-only transactional migration without IO or mutation.
func (s InvitationRecipientIndexTransactionalMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := (InvitationRecipientIndexMigrationSource{Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return transactionalIndexMigration(steps[0])
}

func transactionalIndexMigration(original migrations.Migration) ([]migrations.Migration, error) {
	// Only native trusted index literals reach this conversion. Retain
	// every index byte except PostgreSQL's transaction-incompatible keyword; the
	// new name and transaction mode make the alternate checksum explicit.
	step, err := migrations.NewMigration(original.Version(), original.Name()+"_transactional", migrations.TransactionModeDefault, strings.Replace(original.UpSQL(), "CONCURRENTLY ", "", 1), original.DownSQL())
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{step}, nil
}

// DeletionPlanIndexTransactionalMigrationSource explicitly selects
// DeletionPlanIndexMigrationSource with a blocking, transactional build of its
// exact unique lookup index, for migration runners that cannot run concurrent
// steps. The table step is unchanged. Choose one source at the allocated
// versions, never both variants or a replacement for installed concurrent
// history. The index is built in the history that creates the empty table, so
// the build blocks no existing writes; on a populated table apply it only in a
// bounded operator window with transaction and lock timeouts.
type DeletionPlanIndexTransactionalMigrationSource struct {
	Version, LookupVersion migrations.Version
}

// Load preserves the native source's validation and returns the unchanged
// table step and one detached forward-only transactional lookup step.
func (s DeletionPlanIndexTransactionalMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	steps, err := (DeletionPlanIndexMigrationSource{Version: s.Version, LookupVersion: s.LookupVersion}).Load(ctx)
	if err != nil {
		return nil, err
	}
	lookup, err := transactionalIndexMigration(steps[1])
	if err != nil {
		return nil, err
	}
	return []migrations.Migration{steps[0], lookup[0]}, nil
}
