package postgres

import (
	"fmt"
	"io"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
)

// MFAPasswordReaderConfig selects only the existing completed password/MFA
// session authority and organization read policy. Session's profile must name
// password/identity/password, with its native audience and primary read budget.
// Core retains organization.Config's explicit limits, clock, canonical-ID and
// policy semantics. Collaborators must safely support concurrent reads.
type MFAPasswordReaderConfig struct {
	Core          organization.Config
	Session       sessionpg.SessionServiceConfig
	Authorization authorization.Service
}

// NewMFAPasswordReader composes read-only Get and ListMembers with genuine
// selected current password/MFA authority. It does no IO and owns no resources;
// the borrowed primary pool must outlive calls. Install the selected session,
// password, MFA, identity, authorization and organization histories first.
// There is no single-factor fallback, HTTP handler, active selection, mutation,
// cache, new persistence or application-written authentication engine.
func NewMFAPasswordReader(pool *database.Pool, config MFAPasswordReaderConfig) (*organization.MFAPasswordReader, error) {
	profile := config.Session.Profile
	if profile.AuthenticationMethod != "password" || profile.CredentialKind != identity.CredentialPassword || profile.CredentialOwner != "identity/password" {
		return nil, organization.ErrInvalidInput
	}
	sessions, err := sessionpg.NewSelectedSessionService(pool, sessionpg.SelectedSessionServiceConfig{
		Repository: config.Session.Repository,
		Validation: config.Session.Validation,
		Admission:  sessionpg.SelectedSessionAdmissionConfig{MFAPassword: &profile},
	})
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: config.Core.MaximumDuration})
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	return organization.NewMFAPasswordReader(sessions, repository, config.Authorization, config.Core)
}

func (MFAPasswordReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.MFAPasswordReaderConfig(redacted)")
}
func (MFAPasswordReaderConfig) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
func (MFAPasswordReaderConfig) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
