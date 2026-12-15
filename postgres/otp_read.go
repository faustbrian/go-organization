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

// OTPReaderConfig selects only the existing native OTP session authority and
// organization read policy. Session includes the exact trusted deployment,
// audience, authorization namespace and bounded primary read profile. Core
// retains organization.Config semantics. Borrowed dependencies must support
// concurrent reads and outlive calls.
type OTPReaderConfig struct {
	Core          organization.Config
	Session       sessionpg.OTPSessionServiceConfig
	Authorization authorization.Service
}

// NewOTPReader composes read-only Get, ListMembers and current-self
// ListOrganizations with session/postgres.NewOTPSessionService. It performs no
// IO and owns no resources; the borrowed primary pool must outlive calls.
// Install the selected identity, authorization, identifier, OTP-capable session
// and organization histories first. No password fallback, new SQL/schema,
// signup/signin engine, active selection or mutation authority is added.
func NewOTPReader(pool *database.Pool, config OTPReaderConfig) (*organization.OTPReader, error) {
	sessions, err := sessionpg.NewOTPSessionService(pool, config.Session)
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: config.Core.MaximumDuration})
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	return organization.NewOTPReader(sessions, repository, config.Authorization, config.Core)
}

func (OTPReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.OTPReaderConfig(redacted)")
}
func (OTPReaderConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (OTPReaderConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }
