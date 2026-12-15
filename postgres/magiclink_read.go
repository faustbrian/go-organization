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

// MagicLinkReaderConfig selects only the native single-factor magic-link
// session authority and organization read policy. Session binds the trusted
// global authority, user policy namespace, audience, keys and primary read
// budgets. Core retains organization.Config semantics. Borrowed dependencies
// must support concurrent reads and outlive calls.
type MagicLinkReaderConfig struct {
	Core          organization.Config
	Session       sessionpg.MagicLinkSessionServiceConfig
	Authorization authorization.Service
}

// NewMagicLinkReader composes Get, ListMembers and current-self
// ListOrganizations through the existing native magic-link cookie reader. It
// performs no IO and owns no resources; the borrowed primary pool outlives calls.
// Install identity/identifier, authorization, session magic-link and organization
// histories first. It adds no issuance, password/OTP/MFA fallback, HTTP, active
// selection, mutation, cache or schema.
func NewMagicLinkReader(pool *database.Pool, config MagicLinkReaderConfig) (*organization.MagicLinkReader, error) {
	sessions, err := sessionpg.NewMagicLinkSessionService(pool, config.Session)
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: config.Core.MaximumDuration})
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	return organization.NewMagicLinkReader(sessions, repository, config.Authorization, config.Core)
}

func (MagicLinkReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.MagicLinkReaderConfig(redacted)")
}
func (MagicLinkReaderConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (MagicLinkReaderConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
