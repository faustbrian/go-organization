package organization

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MFAPasswordListMyTeamsRequest selects the exact completed password/MFA cookie
// and organization, never another user or an active-team selection. Limit is
// 1..100; Cursor is empty or the last returned team ID for the existing exclusive
// bytewise keyset. Credentials are borrowed for this call, never made bearer.
type MFAPasswordListMyTeamsRequest struct {
	TenantID       identity.TenantID
	Credential     session.Credential
	OrganizationID ID
	Cursor         string
	Limit          uint32
	CorrelationID  string
}

// ListMyTeams returns a bounded page of the authenticated user's current teams
// in the selected organization. The team profile must be explicitly enabled.
// It retains the existing membership-only team query and operation policy, and
// revalidates the exact cookie and current factor after policy callbacks without
// extending the initial observation's validity. No mutation or selection occurs.
func (s *MFAPasswordReader) ListMyTeams(ctx context.Context, r MFAPasswordListMyTeamsRequest) (out View, err error) {
	defer func() {
		if recover() != nil {
			out, err = View{}, ErrUnavailable
		}
	}()
	if s == nil || s.core == nil {
		return View{}, ErrInvalidInput
	}
	request := TeamReadRequest{Authentication: Authentication{TenantID: r.TenantID}, OrganizationID: r.OrganizationID, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}
	var original session.GetResult
	authenticated := false
	view, err := s.core.readTeamsWithAuthentication(ctx, request, ListMyTeams, func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		if authenticated && original.ValidateAt(s.core.config.Clock.Now()) != nil {
			return session.GetResult{}, "", ErrForbidden
		}
		observed, actor, err := s.authenticate(ctx, r.TenantID, r.Credential)
		if err != nil {
			return session.GetResult{}, "", err
		}
		if !authenticated {
			original, authenticated = observed, true
		}
		return observed, actor, nil
	})
	if err != nil {
		return View{}, err
	}
	if original.ValidateAt(s.core.config.Clock.Now()) != nil {
		return View{}, ErrForbidden
	}
	return view, nil
}

func (MFAPasswordListMyTeamsRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.MFAPasswordListMyTeamsRequest(redacted)")
}
func (MFAPasswordListMyTeamsRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (MFAPasswordListMyTeamsRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
