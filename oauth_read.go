package organization

import (
	"context"
	"fmt"
	"io"

	authentication "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OAuthReadRequest selects the original social OAuth cookie, tenant and an
// explicit organization. It grants no mutation or active-selection authority.
// Get requires zero Cursor/Limit; ListMembers uses an exclusive user cursor and
// a limit of 1..100. Credential custody is borrowed only for this invocation.
type OAuthReadRequest struct {
	TenantID       identity.TenantID
	Credential     session.Credential
	OrganizationID ID
	CorrelationID  string
	Cursor         identity.UserID
	Limit          uint32
}

// OAuthReader exposes Get, ListMembers and current-self ListOrganizations
// through a separately selected native social OAuth session owner. Collaborators
// must support concurrent reads and outlive calls. It owns no resources,
// goroutines, cache or issuance engine.
type OAuthReader struct{ core *Service }

// NewOAuthReader validates immutable read composition without IO. Sessions must
// be the genuine native OAuth owner validating the linked provider credential
// and original known-empty factor authority; structural metadata cannot replace
// those checks. Config preserves existing bounded organization/policy semantics.
// NewService, other authentication profiles and mutations remain unchanged.
func NewOAuthReader(sessions *session.SessionService, repository Repository, policy authorization.Service, config Config) (*OAuthReader, error) {
	core, err := NewService(sessions, repository, policy, config)
	if err != nil {
		return nil, err
	}
	return &OAuthReader{core: core}, nil
}

// Get returns the current organization after exact OAuth-cookie admission,
// current membership and identity.organization.get policy admission.
func (s *OAuthReader) Get(ctx context.Context, r OAuthReadRequest) (View, error) {
	return s.read(ctx, r, Get)
}

// ListMembers returns one bounded member page after exact OAuth-cookie
// admission, current membership and identity.organization.member.list policy.
func (s *OAuthReader) ListMembers(ctx context.Context, r OAuthReadRequest) (View, error) {
	return s.read(ctx, r, ListMembers)
}

func (s *OAuthReader) read(ctx context.Context, r OAuthReadRequest, op Operation) (out View, err error) {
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

func (s *OAuthReader) authenticate(ctx context.Context, tenant identity.TenantID, credential session.Credential) (session.GetResult, identity.UserID, error) {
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
	if err != nil || spec.TenantID != tenant || spec.Authentication.Kind != session.AuthenticationVerified {
		return session.GetResult{}, "", ErrForbidden
	}
	proof := spec.Authentication.Proof
	if proof.Method != "oauth" || proof.Assurance != authentication.AssuranceSingleFactor || proof.Purpose != "session-issue" {
		return session.GetResult{}, "", ErrForbidden
	}
	vector, err := spec.Authority.Bindings()
	// session/postgres's native OAuth owner checks the linked provider credential
	// and zero active factors against this original present factor fence. Removing
	// that dimension would lose the issuer's factor-enrollment revocation boundary.
	if err != nil || !vector.Factor.Present || vector.Organization.Present || vector.Passkey.Present || observed.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
		return session.GetResult{}, "", ErrForbidden
	}
	if _, continued := observed.Session.CredentialContinuation(); continued {
		return session.GetResult{}, "", ErrForbidden
	}
	return observed, spec.UserID, nil
}

func (OAuthReadRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.OAuthReadRequest(redacted)")
}
func (OAuthReadRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (OAuthReadRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (OAuthReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.OAuthReader(redacted)")
}
func (OAuthReader) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (OAuthReader) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
