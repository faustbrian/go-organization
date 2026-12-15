package organization

import (
	"context"
	"fmt"
	"io"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MagicLinkReadRequest selects the original magic-link cookie, tenant and an
// explicit organization. It grants no mutation or active-selection authority.
// Get requires zero Cursor/Limit; ListMembers uses an exclusive user cursor and
// a limit of 1..100. Credential custody is borrowed only for this invocation.
type MagicLinkReadRequest struct {
	TenantID       identity.TenantID
	Credential     session.Credential
	OrganizationID ID
	CorrelationID  string
	Cursor         identity.UserID
	Limit          uint32
}

// MagicLinkReader exposes Get, ListMembers and current-self ListOrganizations
// through the separately selected native single-factor magic-link session owner.
// Collaborators must support concurrent reads and outlive calls. It owns no
// resources, goroutines, cache or issuance engine.
type MagicLinkReader struct{ core *Service }

// NewMagicLinkReader validates immutable read composition without IO. Sessions
// must be the native magic-link owner that validates original verified-email
// provenance and current authority; historical metadata alone is not proof.
// Config preserves existing bounded organization/policy semantics. NewService,
// other authentication profiles and mutations remain unchanged.
func NewMagicLinkReader(sessions *session.SessionService, repository Repository, policy authorization.Service, config Config) (*MagicLinkReader, error) {
	core, err := NewService(sessions, repository, policy, config)
	if err != nil {
		return nil, err
	}
	return &MagicLinkReader{core: core}, nil
}

// Get returns the current organization after exact magic-link cookie admission,
// current membership and identity.organization.get policy admission.
func (s *MagicLinkReader) Get(ctx context.Context, r MagicLinkReadRequest) (View, error) {
	return s.read(ctx, r, Get)
}

// ListMembers returns one bounded member page after exact magic-link cookie
// admission, current membership and identity.organization.member.list policy.
func (s *MagicLinkReader) ListMembers(ctx context.Context, r MagicLinkReadRequest) (View, error) {
	return s.read(ctx, r, ListMembers)
}

func (s *MagicLinkReader) read(ctx context.Context, r MagicLinkReadRequest, op Operation) (out View, err error) {
	defer func() {
		if recover() != nil {
			out, err = View{}, ErrUnavailable
		}
	}()
	request := ReadRequest{Authentication: Authentication{TenantID: r.TenantID}, OrganizationID: r.OrganizationID, CorrelationID: r.CorrelationID, Cursor: r.Cursor, Limit: r.Limit}
	if s == nil || s.core == nil || ctx == nil || !safeID(string(r.TenantID)) || !validReadRequest(request, op) {
		return View{}, ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return View{}, err
	}
	if r.Credential.Kind() != session.CredentialCookie {
		return View{}, ErrForbidden
	}
	bounded, cancel := context.WithTimeout(ctx, s.core.config.MaximumDuration)
	defer cancel()
	if s.core.config.ValidateCanonicalID(bounded, r.OrganizationID) != nil {
		return View{}, ErrInvalidInput
	}
	observed, actor, err := s.authenticate(bounded, r.TenantID, r.Credential)
	if err != nil {
		return View{}, err
	}
	return s.core.readAuthenticated(bounded, request, op, observed, actor)
}

func (s *MagicLinkReader) authenticate(ctx context.Context, tenant identity.TenantID, credential session.Credential) (session.GetResult, identity.UserID, error) {
	if !safeID(string(tenant)) {
		return session.GetResult{}, "", ErrInvalidInput
	}
	if err := ctx.Err(); err != nil {
		return session.GetResult{}, "", err
	}
	if credential.Kind() != session.CredentialCookie {
		return session.GetResult{}, "", ErrForbidden
	}
	observed, err := s.core.sessions.Get(ctx, session.GetRequest{TenantID: tenant, Credential: credential})
	if err != nil {
		return session.GetResult{}, "", publicError(ctx, err)
	}
	if observed.ValidateAt(s.core.config.Clock.Now()) != nil {
		return session.GetResult{}, "", ErrForbidden
	}
	spec, err := observed.Session.Bindings()
	if err != nil || spec.TenantID != tenant || spec.Authentication.Kind != session.AuthenticationMagicLink {
		return session.GetResult{}, "", ErrForbidden
	}
	// session/postgres.NewMagicLinkSessionService validates the exact original
	// verified email and current owner epochs. Grant expiry is historical after
	// issuance, so it must not replace the session owner's original read deadline.
	if _, err := observed.Session.MagicLinkAuthentication().Bindings(); err != nil {
		return session.GetResult{}, "", ErrForbidden
	}
	vector, err := spec.Authority.Bindings()
	if err != nil || vector.Factor.Present || vector.Organization.Present || vector.Passkey.Present || observed.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
		return session.GetResult{}, "", ErrForbidden
	}
	if _, continued := observed.Session.CredentialContinuation(); continued {
		return session.GetResult{}, "", ErrForbidden
	}
	return observed, spec.UserID, nil
}

func (MagicLinkReadRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.MagicLinkReadRequest(redacted)")
}
func (MagicLinkReadRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (MagicLinkReadRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (MagicLinkReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.MagicLinkReader(redacted)")
}
func (MagicLinkReader) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (MagicLinkReader) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
