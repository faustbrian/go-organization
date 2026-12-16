package postgres_test

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	migrations "github.com/faustbrian/go-migrations/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestMembershipSubjectIndexMigrationRejectsInvalidInput(t *testing.T) {
	for _, version := range []migrations.Version{0, math.MaxInt64 + 1} {
		steps, err := (organizationpg.MembershipSubjectIndexMigrationSource{Version: version}).Load(t.Context())
		if !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
			t.Fatal("invalid permanent migration version accepted", version, err)
		}
	}
	source := organizationpg.MembershipSubjectIndexMigrationSource{Version: 401}
	if steps, err := source.Load(nil); !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
		t.Fatal("nil context accepted", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := source.Load(cancelled); !errors.Is(err, context.Canceled) || len(steps) != 0 {
		t.Fatal("cancelled context lost", err)
	}
	expired, stop := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer stop()
	if steps, err := source.Load(expired); !errors.Is(err, context.DeadlineExceeded) || len(steps) != 0 {
		t.Fatal("expired context lost", err)
	}
}

func TestMembershipSubjectIndexMigrationIsOneDetachedConcurrentForwardStep(t *testing.T) {
	const sql = `CREATE INDEX CONCURRENTLY organization_membership_subject
ON organization.memberships(tenant_id,user_id,organization_id);`
	for _, version := range []migrations.Version{1, 401, math.MaxInt64} {
		source := organizationpg.MembershipSubjectIndexMigrationSource{Version: version}
		steps, err := source.Load(t.Context())
		if err != nil || len(steps) != 1 {
			t.Fatal("single optional migration unavailable", version, err)
		}
		step := steps[0]
		if step.Version() != version || step.Name() != "organization_membership_subject" || step.TransactionMode() != migrations.TransactionModeNone || step.UpSQL() != sql || step.DownSQL() != "" {
			t.Fatal("all-state index identity, transaction mode or forward-only SQL changed", version)
		}
		steps[0] = migrations.Migration{}
		again, err := source.Load(t.Context())
		if err != nil || len(again) != 1 || again[0] != step {
			t.Fatal("returned slice mutated migration history", err)
		}
	}
}
