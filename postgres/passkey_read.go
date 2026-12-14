package postgres

import (
	"fmt"
	"io"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
)

// PasskeyReaderConfig selects only the existing native passkey-only session
// authority and organization read policy. Session includes the trusted RP,
// audience, primary read budget and borrowed passkey owner's current mapping and
// known-empty factor authority. Core retains organization.Config semantics.
// Borrowed dependencies must support concurrent reads and outlive calls.
type PasskeyReaderConfig struct {
	Core          organization.Config
	Session       sessionpg.PasskeySessionServiceConfig
	Authorization authorization.Service
}

// NewPasskeyReader composes read-only Get, ListMembers and current-self
// ListOrganizations with the existing native passkey-only session owner.
// It performs no IO and owns no resources;
// the borrowed primary pool and session authority must outlive calls. Install
// the selected identity, authorization, MFA, passkey and session histories first,
// and supply the passkey adapter's NewSessionAuthority for the same database/RP.
// No password/MFA fallback, HTTP, active selection, mutation or schema is added.
func NewPasskeyReader(pool *database.Pool, config PasskeyReaderConfig) (*organization.PasskeyReader, error) {
	sessions, err := sessionpg.NewPasskeySessionService(pool, config.Session)
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: config.Core.MaximumDuration})
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	return organization.NewPasskeyReader(sessions, repository, config.Authorization, config.Core)
}

func (PasskeyReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.PasskeyReaderConfig(redacted)")
}
func (PasskeyReaderConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (PasskeyReaderConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }
