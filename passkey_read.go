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

// PasskeyReadRequest selects one exact passkey-only cookie credential, tenant
// and explicit organization. It grants no mutation or active-selection authority.
// Get requires zero Cursor/Limit; ListMembers uses an exclusive user cursor and
// a limit of 1..100. Credential custody is borrowed only for this invocation.
type PasskeyReadRequest struct {
	TenantID       identity.TenantID
	Credential     session.Credential
	OrganizationID ID
	CorrelationID  string
	Cursor         identity.UserID
	Limit          uint32
}

// PasskeyReader exposes only Get and ListMembers through a separately selected
// native passkey-only session owner. Collaborators must support concurrent reads
// and outlive calls. It owns no resources, goroutines, cache or issuance engine.
type PasskeyReader struct{ core *Service }

// NewPasskeyReader validates immutable read composition without IO. Sessions
// must be the genuine native passkey owner validating current RP, credential
// mapping and original known-empty factor authority. Structural metadata is not
// a substitute. Config preserves existing bounded organization/policy semantics;
// NewService, other authentication profiles and mutations remain unchanged.
func NewPasskeyReader(sessions *session.SessionService, repository Repository, policy authorization.Service, config Config) (*PasskeyReader, error) {
	core, err := NewService(sessions, repository, policy, config)
	if err != nil {
		return nil, err
	}
	return &PasskeyReader{core: core}, nil
}

// Get returns the current organization after exact passkey-cookie admission,
// current membership and identity.organization.get policy admission.
func (s *PasskeyReader) Get(ctx context.Context, r PasskeyReadRequest) (View, error) {
	return s.read(ctx, r, Get)
}

// ListMembers returns one bounded member page after exact passkey-cookie
// admission, current membership and identity.organization.member.list policy.
func (s *PasskeyReader) ListMembers(ctx context.Context, r PasskeyReadRequest) (View, error) {
	return s.read(ctx, r, ListMembers)
}

func (s *PasskeyReader) read(ctx context.Context, r PasskeyReadRequest, op Operation) (out View, err error) {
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
	observed, err := s.core.sessions.Get(bounded, session.GetRequest{TenantID: r.TenantID, Credential: r.Credential})
	if err != nil {
		return View{}, publicError(bounded, err)
	}
	if observed.ValidateAt(s.core.config.Clock.Now()) != nil {
		return View{}, ErrForbidden
	}
	spec, err := observed.Session.Bindings()
	if err != nil || spec.TenantID != r.TenantID || spec.Authentication.Kind != session.AuthenticationVerified || spec.Authentication.Proof.Method != "passkey" || spec.Authentication.Proof.Assurance != authentication.AssurancePhishingResistant || spec.Authentication.Proof.Purpose != "session-issue" {
		return View{}, ErrForbidden
	}
	vector, err := spec.Authority.Bindings()
	// session/postgres.NewPasskeySessionService retains a present Factor binding
	// as the original known-empty fence; its native passkey owner verifies zero
	// active factors. Absence or stripping that dimension would lose revocation.
	if err != nil || !vector.Passkey.Present || !vector.Factor.Present || vector.Organization.Present || observed.Session.MFAAuthentication() != (session.MFAAuthentication{}) {
		return View{}, ErrForbidden
	}
	if _, continued := observed.Session.CredentialContinuation(); continued {
		return View{}, ErrForbidden
	}
	return s.core.readAuthenticated(bounded, request, op, observed, spec.UserID)
}

func (PasskeyReadRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.PasskeyReadRequest(redacted)")
}
func (PasskeyReadRequest) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (PasskeyReadRequest) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (PasskeyReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.PasskeyReader(redacted)")
}
func (PasskeyReader) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (PasskeyReader) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
