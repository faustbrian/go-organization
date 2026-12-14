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

// OAuthReaderConfig selects only the native social OAuth session authority and
// organization read policy. Session's profile must name oauth/provider/identity/oauth
// with its native audience and primary read budget. Core retains organization.Config
// semantics. Borrowed dependencies must support concurrent reads and outlive calls.
type OAuthReaderConfig struct {
	Core          organization.Config
	Session       sessionpg.SessionServiceConfig
	Authorization authorization.Service
}

// NewOAuthReader composes read-only Get, ListMembers and current-self
// ListOrganizations with the existing native OAuth cookie owner.
// It performs no IO and owns no resources; the borrowed primary
// pool must outlive calls. Install the selected identity, authorization, MFA, OAuth
// and session histories first. Only the exact OAuth admission profile is selected:
// there is no password/enterprise fallback, HTTP, active selection, mutation, cache,
// new schema or signup/link/token-refresh dependency.
func NewOAuthReader(pool *database.Pool, config OAuthReaderConfig) (*organization.OAuthReader, error) {
	profile := config.Session.Profile
	if profile.AuthenticationMethod != "oauth" || profile.CredentialKind != identity.CredentialProvider || profile.CredentialOwner != "identity/oauth" {
		return nil, organization.ErrInvalidInput
	}
	sessions, err := sessionpg.NewSingleFactorSessionService(pool, sessionpg.SingleFactorSessionServiceConfig{
		Repository: config.Session.Repository,
		Validation: config.Session.Validation,
		Admission:  sessionpg.SingleFactorSessionAdmissionConfig{OAuth: &profile},
	})
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: config.Core.MaximumDuration})
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	return organization.NewOAuthReader(sessions, repository, config.Authorization, config.Core)
}

func (OAuthReaderConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.OAuthReaderConfig(redacted)")
}
func (OAuthReaderConfig) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (OAuthReaderConfig) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }
