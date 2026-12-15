package organization

import (
	"fmt"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// TeamActiveSet changes only the exact authenticated browser session's active
// team preference. A selection does not grant organization or team authority.
const TeamActiveSet Operation = "identity.organization.team.active-set"

// OptionalTeamID distinguishes an exact selected team from explicit none.
// Present requires a canonical nonzero 22-character identity ID in Value; absent
// requires an empty Value. It carries no membership or authorization evidence.
type OptionalTeamID struct {
	Present bool
	Value   ID
}

// ActiveTeamSelection is a non-secret current preference for one stable session.
// TeamID's explicit none state means no team is selected, never a default team.
// This structural projection does not authenticate the session or its actor.
type ActiveTeamSelection struct {
	SessionID string
	TeamID    OptionalTeamID
}

// TeamActiveSetAuthentication borrows original cookie and CSRF custody for one
// browser-only operation. Cookie is the opaque existing credential value, not
// bearer-transport permission. Native execution must authenticate that cookie,
// check CSRF and revalidate the exact active session and actor; no fallback is
// allowed. Copies retain the CSRF token's shared reveal custody.
type TeamActiveSetAuthentication struct {
	TenantID identity.TenantID
	Cookie   authentication.BearerCredential
	CSRF     session.CSRFToken
}

// TeamActiveSetRequest is stable keyed intent to select a team or explicit none
// for exactly SessionID. The actor and any selected organization come from the
// original session. Without selected organization, the native owner resolves
// a unique current membership; the caller cannot supply an organization.
// Retain the exact key and intent after uncertainty.
type TeamActiveSetRequest struct {
	Authentication TeamActiveSetAuthentication
	SessionID      string
	TeamID         OptionalTeamID
	IdempotencyKey identity.IdempotencyKey
	CorrelationID  string
}

// TeamActiveSetResult returns the selected team or explicit none for the original
// stable session. It exposes no credential, proof or authorization grant.
type TeamActiveSetResult struct {
	Selection ActiveTeamSelection
}

// Validate checks bounded syntax and structural cookie, CSRF and key custody
// without consuming it. It performs no I/O, session/actor authentication, CSRF
// verification, membership decision or command allocation.
func (r TeamActiveSetRequest) Validate() error {
	if !safeID(string(r.Authentication.TenantID)) || !safeID(r.SessionID) || !safeID(r.CorrelationID) || r.IdempotencyKey == (identity.IdempotencyKey{}) || r.Authentication.CSRF == (session.CSRFToken{}) {
		return ErrInvalidInput
	}
	if _, err := session.ParseToken(r.Authentication.Cookie.Token()); err != nil {
		return ErrInvalidInput
	}
	if !r.TeamID.Present {
		if r.TeamID.Value != "" {
			return ErrInvalidInput
		}
		return nil
	}
	if _, err := identity.ParseSubjectID(string(r.TeamID.Value)); err != nil {
		return ErrInvalidInput
	}
	return nil
}

// Format redacts cookie, CSRF and request metadata from diagnostics.
func (TeamActiveSetAuthentication) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.TeamActiveSetAuthentication(redacted)"))
}

// MarshalJSON rejects accidental export of borrowed browser custody.
func (TeamActiveSetAuthentication) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// MarshalText rejects implicit text and map-key export of browser custody.
func (TeamActiveSetAuthentication) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// Format redacts cookie, CSRF, key and selectors from diagnostics.
func (TeamActiveSetRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.TeamActiveSetRequest(redacted)"))
}

// MarshalJSON rejects accidental export of request custody.
func (TeamActiveSetRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// MarshalText rejects implicit text and map-key export of request custody.
func (TeamActiveSetRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
