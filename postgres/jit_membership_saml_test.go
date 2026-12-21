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

func TestSAMLProviderJITMembershipRequiresOriginalCreationWork(t *testing.T) {
	prepared, err := NewProviderJITMembership(providerJITMembershipInput())
	if err != nil {
		t.Fatal(err)
	}
	// This uninitialized handle reaches only the existing original-Work guard;
	// no database, transaction or creation receipt is fabricated.
	repository := &Repository{pool: &database.Pool{}, maximum: time.Second}
	var invalid identity.InvalidInputError
	if err := repository.ApplySAMLProviderJITMembership(context.Background(), kernel.Work{}, nil, identity.Command{}, prepared); !errors.As(err, &invalid) {
		t.Fatal("SAML membership accepted Work outside its original callback", err)
	}
	var denied identity.ForbiddenError
	if err := repository.ApplySAMLProviderJITMembership(context.Background(), kernel.Work{}, nil, identity.Command{}, ProviderJITMembership{}); !errors.As(err, &denied) {
		t.Fatal("SAML membership accepted zero preparation", err)
	}
}
