package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

func TestOAuth2ProviderJITMembershipRequiresOriginalCreationWork(t *testing.T) {
	prepared, err := NewProviderJITMembership(providerJITMembershipInput())
	if err != nil {
		t.Fatal(err)
	}
	// An uninitialized pool handle lets the test exercise the Work guard only.
	// No transaction or creation receipt is fabricated and no database is used.
	repository := &Repository{pool: &database.Pool{}, maximum: time.Second}
	var invalid identity.InvalidInputError
	if err := repository.ApplyOAuth2ProviderJITMembership(context.Background(), kernel.Work{}, nil, identity.Command{}, prepared); !errors.As(err, &invalid) {
		t.Fatal("OAuth2 membership accepted Work outside its original callback", err)
	}
	var denied identity.ForbiddenError
	if err := repository.ApplyOAuth2ProviderJITMembership(context.Background(), kernel.Work{}, nil, identity.Command{}, ProviderJITMembership{}); !errors.As(err, &denied) {
		t.Fatal("OAuth2 membership accepted zero preparation", err)
	}
}

func TestProviderJITMembershipMatchesOnlyInitialActiveTarget(t *testing.T) {
	input := providerJITMembershipInput()
	initial := identity.User{TenantID: input.Owner.TenantID, ID: input.UserID, Status: identity.StatusActive, Version: 1}
	if !matchesProviderJITCreatedUser(initial, input) {
		t.Fatal("initial active target metadata rejected")
	}
	for name, change := range map[string]func(*identity.User){
		"other tenant":   func(u *identity.User) { u.TenantID = "other" },
		"other target":   func(u *identity.User) { u.ID = "other" },
		"existing user":  func(u *identity.User) { u.Version = 2 },
		"inactive user":  func(u *identity.User) { u.Status = identity.StatusSuspended },
		"missing target": func(u *identity.User) { u.ID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := initial
			change(&candidate)
			if matchesProviderJITCreatedUser(candidate, input) {
				t.Fatal("non-initial or different target passed the shared membership check")
			}
		})
	}
}
