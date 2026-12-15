package organization

import (
	"context"
	"fmt"
	"io"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OTPReadRequest selects the original email/phone OTP cookie, tenant and an
// explicit organization. It grants no mutation or active-selection authority.
// Get requires zero Cursor/Limit; ListMembers uses an exclusive user cursor and
// a limit of 1..100. Credential custody is borrowed only for this invocation.
type OTPReadRequest struct {
	TenantID       identity.TenantID
	Credential     session.Credential
	OrganizationID ID
	CorrelationID  string
	Cursor         identity.UserID
	Limit          uint32
}

// OTPListOrganizationsRequest selects the exact native OTP cookie and tenant,
// never a target user or active organization. Limit is 1..200; Cursor is empty
// or an unchanged returned tenant/subject/policy-bound continuation.
type OTPListOrganizationsRequest struct {
	TenantID      identity.TenantID
	Credential    session.Credential
	Cursor        OrganizationCursor
	Limit         uint32
	CorrelationID string
}

// OTPReader exposes Get, ListMembers and current-self ListOrganizations through
// a separately selected native OTP session owner. Collaborators must support
// concurrent reads and outlive calls. It owns no resources, goroutines, cache or
// issuance engine; other authentication and mutation profiles are unchanged.
type OTPReader struct{ core *Service }

// NewOTPReader validates immutable read composition without IO. Sessions must
// be the genuine native OTP owner checking the original verified identifier and
// current directory/session/authorization authority. Historical OTP metadata
// cannot replace those checks. Config retains existing bounded organization and
// policy semantics; the original OTP deadline does not expire an issued session.
func NewOTPReader(sessions *session.SessionService, repository Repository, policy authorization.Service, config Config) (*OTPReader, error) {
	core, err := NewService(sessions, repository, policy, config)
	if err != nil {
		return nil, err
	}
	return &OTPReader{core: core}, nil
}

// Get returns the current organization after exact OTP-cookie admission,
// current membership and identity.organization.get policy admission.
func (s *OTPReader) Get(ctx context.Context, r OTPReadRequest) (View, error) {
	return s.read(ctx, r, Get)
}

// ListMembers returns one bounded member page after exact OTP-cookie admission,
// current membership and identity.organization.member.list policy admission.
func (s *OTPReader) ListMembers(ctx context.Context, r OTPReadRequest) (View, error) {
	return s.read(ctx, r, ListMembers)
}

func (s *OTPReader) read(ctx context.Context, r OTPReadRequest, op Operation) (out View, err error) {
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

// ListOrganizations shares the existing bounded current-self page, visible
// cursor, membership/policy filtering and original freshness checks. It repeats
// exact cookie admission after callbacks, without bearer or password fallback.
func (s *OTPReader) ListOrganizations(ctx context.Context, r OTPListOrganizationsRequest) (ListOrganizationsResult, error) {
	if s == nil || s.core == nil {
		return ListOrganizationsResult{}, ErrInvalidInput
	}
	request := ListOrganizationsRequest{Authentication: Authentication{TenantID: r.TenantID}, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}
	return s.core.listOrganizations(ctx, request, func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		return s.authenticate(ctx, r.TenantID, r.Credential)
	})
}

func (s *OTPReader) authenticate(ctx context.Context, tenant identity.TenantID, credential session.Credential) (session.GetResult, identity.UserID, error) {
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
	if err != nil || spec.TenantID != tenant || spec.Authentication.Kind != session.AuthenticationOTP {
		return session.GetResult{}, "", ErrForbidden
	}
	if _, err := observed.Session.OTPAuthentication().Bindings(); err != nil {
		return session.GetResult{}, "", ErrForbidden
	}
	vector, err := spec.Authority.Bindings()
	// session/postgres.NewOTPSessionService checks the original verified
	// identifier and current authority. Its OTP-only profile has no selected
	// organization, independent factor or passkey owner to strip or substitute.
	if err != nil || vector.Organization.Present || vector.Factor.Present || vector.Passkey.Present || observed.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
		return session.GetResult{}, "", ErrForbidden
	}
	if _, continued := observed.Session.CredentialContinuation(); continued {
		return session.GetResult{}, "", ErrForbidden
	}
	return observed, spec.UserID, nil
}

func (OTPReadRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.OTPReadRequest(redacted)")
}
func (OTPReadRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (OTPReadRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (OTPListOrganizationsRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.OTPListOrganizationsRequest(redacted)")
}
func (OTPListOrganizationsRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (OTPListOrganizationsRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

func (OTPReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.OTPReader(redacted)")
}
func (OTPReader) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (OTPReader) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
