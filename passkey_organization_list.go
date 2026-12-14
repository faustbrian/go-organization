package organization

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// PasskeyListOrganizationsRequest selects the exact native passkey-only cookie
// and tenant, never a target user or active organization. Limit is 1..200;
// Cursor is empty or an unchanged returned tenant/subject/policy-bound locator.
// Credential custody is borrowed for this call and never converted to bearer.
type PasskeyListOrganizationsRequest struct {
	TenantID      identity.TenantID
	Credential    session.Credential
	Cursor        OrganizationCursor
	Limit         uint32
	CorrelationID string
}

// ListOrganizations returns a bounded current-self organization page through
// exact passkey-only cookie admission. It shares Service.ListOrganizations'
// current membership/policy filtering, cursor and original freshness semantics,
// including exact credential revalidation after callbacks. It performs no
// mutation, active selection or fallback to another authentication profile.
func (s *PasskeyReader) ListOrganizations(ctx context.Context, r PasskeyListOrganizationsRequest) (ListOrganizationsResult, error) {
	if s == nil || s.core == nil {
		return ListOrganizationsResult{}, ErrInvalidInput
	}
	request := ListOrganizationsRequest{Authentication: Authentication{TenantID: r.TenantID}, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}
	return s.core.listOrganizations(ctx, request, func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		return s.authenticate(ctx, r.TenantID, r.Credential)
	})
}

func (PasskeyListOrganizationsRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.PasskeyListOrganizationsRequest(redacted)")
}
func (PasskeyListOrganizationsRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (PasskeyListOrganizationsRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
