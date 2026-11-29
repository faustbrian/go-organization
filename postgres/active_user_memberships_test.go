package postgres_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

type failedActiveMembershipReader struct {
	calls int
	err   error
}

func (q *failedActiveMembershipReader) Query(context.Context, string, ...any) (*kernel.WorkRows, error) {
	q.calls++
	return nil, q.err
}

func TestReadActiveUserMembershipsRejectsInvalidInputBeforeQuery(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		tenant identity.TenantID
		user   identity.UserID
	}{
		{name: "nil-context", tenant: "tenant", user: "user"},
		{name: "empty-tenant", ctx: t.Context(), user: "user"},
		{name: "invalid-tenant", ctx: t.Context(), tenant: "bad tenant", user: "user"},
		{name: "empty-user", ctx: t.Context(), tenant: "tenant"},
		{name: "invalid-user", ctx: t.Context(), tenant: "tenant", user: "bad user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := new(failedActiveMembershipReader)
			got, err := organizationpg.ReadActiveUserMemberships(tc.ctx, reader, tc.tenant, tc.user)
			if !errors.Is(err, organization.ErrInvalidInput) || got != nil || reader.calls != 0 {
				t.Fatal("invalid input queried or returned memberships", got, err, reader.calls)
			}
		})
	}
	if got, err := organizationpg.ReadActiveUserMemberships(t.Context(), nil, "tenant", "user"); !errors.Is(err, organization.ErrInvalidInput) || got != nil {
		t.Fatal("nil reader accepted", got, err)
	}
}

func TestReadActiveUserMembershipsRedactsFailuresAndPreservesCancellation(t *testing.T) {
	for _, dependency := range []error{errors.New("private dependency diagnostic"), nil} {
		reader := &failedActiveMembershipReader{err: dependency}
		got, err := organizationpg.ReadActiveUserMemberships(t.Context(), reader, "tenant", "user")
		if !errors.Is(err, organization.ErrUnavailable) || got != nil || reader.calls != 1 {
			t.Fatal("dependency failure leaked or became empty success", got, err, reader.calls)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	reader := new(failedActiveMembershipReader)
	got, err := organizationpg.ReadActiveUserMemberships(ctx, reader, "tenant", "user")
	if !errors.Is(err, context.Canceled) || got != nil || reader.calls != 0 {
		t.Fatal("cancelled input queried or disclosed facts", got, err, reader.calls)
	}
}
