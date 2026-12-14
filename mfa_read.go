package organization

import (
	"context"
	"fmt"
	"io"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MFAPasswordReadRequest selects the exact completed password/MFA cookie
// credential, tenant and explicit organization. It grants no mutation or active
// organization selection authority. Get requires zero Cursor/Limit;
// ListMembers uses the existing exclusive user cursor and a limit of 1..100.
// Credentials are borrowed only for the invocation and never converted to bearer.
type MFAPasswordReadRequest struct {
	TenantID       identity.TenantID
	Credential     session.Credential
	OrganizationID ID
	CorrelationID  string
	Cursor         identity.UserID
	Limit          uint32
}

// MFAPasswordReader exposes Get, ListMembers, current-self ListOrganizations and
// ListMyTeams through a separately selected native password/MFA session owner.
// Collaborators are borrowed, concurrency-safe and must outlive calls; there are
// no owned goroutines or caches. NewService and all mutation/active-selection
// profiles are unchanged.
type MFAPasswordReader struct{ core *Service }

// NewMFAPasswordReader validates immutable read composition without IO.
// Sessions must be the genuine selected password/MFA owner; structural session
// metadata cannot replace native current-factor and credential validation.
// Config retains the existing bounded organization/policy validation semantics.
func NewMFAPasswordReader(sessions *session.SessionService, repository Repository, policy authorization.Service, config Config) (*MFAPasswordReader, error) {
	core, err := NewService(sessions, repository, policy, config)
	if err != nil {
		return nil, err
	}
	return &MFAPasswordReader{core: core}, nil
}

// Get returns the current organization only after exact cookie session,
// membership and identity.organization.get policy admission.
func (s *MFAPasswordReader) Get(ctx context.Context, r MFAPasswordReadRequest) (View, error) {
	return s.read(ctx, r, Get)
}

// ListMembers returns one bounded current member page after exact cookie
// session, membership and identity.organization.member.list policy admission.
func (s *MFAPasswordReader) ListMembers(ctx context.Context, r MFAPasswordReadRequest) (View, error) {
	return s.read(ctx, r, ListMembers)
}

func (s *MFAPasswordReader) read(ctx context.Context, r MFAPasswordReadRequest, op Operation) (out View, err error) {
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

func (s *MFAPasswordReader) authenticate(ctx context.Context, tenant identity.TenantID, credential session.Credential) (session.GetResult, identity.UserID, error) {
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
	if err != nil || spec.TenantID != tenant || spec.Authentication.Kind != session.AuthenticationVerified || spec.Authentication.Proof.Method != "password" {
		return session.GetResult{}, "", ErrForbidden
	}
	vector, err := spec.Authority.Bindings()
	if err != nil || !vector.Factor.Present || vector.Organization.Present || vector.Passkey.Present {
		return session.GetResult{}, "", ErrForbidden
	}
	if _, err := observed.Session.MFAAuthentication().Bindings(); err != nil {
		return session.GetResult{}, "", ErrForbidden
	}
	return observed, spec.UserID, nil
}

func (MFAPasswordReadRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.MFAPasswordReadRequest(redacted)")
}
func (MFAPasswordReadRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (MFAPasswordReadRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (MFAPasswordReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.MFAPasswordReader(redacted)")
}
func (MFAPasswordReader) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (MFAPasswordReader) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
