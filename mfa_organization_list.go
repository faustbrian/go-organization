package organization

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MFAPasswordListOrganizationsRequest selects the exact completed password/MFA
// cookie and tenant, never a target user or active organization. Limit is 1..200;
// Cursor is empty or an unchanged returned tenant/subject/policy-bound locator.
// Credentials are borrowed for this call and never converted to bearer form.
type MFAPasswordListOrganizationsRequest struct {
	TenantID      identity.TenantID
	Credential    session.Credential
	Cursor        OrganizationCursor
	Limit         uint32
	CorrelationID string
}

// ListOrganizations returns a bounded current-self organization page through
// exact password/MFA cookie admission. It shares Service.ListOrganizations'
// current membership/policy filtering, cursor and original freshness semantics,
// including exact credential revalidation after callbacks. It performs no
// mutation, active selection or single-factor fallback.
func (s *MFAPasswordReader) ListOrganizations(ctx context.Context, r MFAPasswordListOrganizationsRequest) (ListOrganizationsResult, error) {
	if s == nil || s.core == nil {
		return ListOrganizationsResult{}, ErrInvalidInput
	}
	request := ListOrganizationsRequest{Authentication: Authentication{TenantID: r.TenantID}, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}
	return s.core.listOrganizations(ctx, request, func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		return s.authenticate(ctx, r.TenantID, r.Credential)
	})
}

func (MFAPasswordListOrganizationsRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.MFAPasswordListOrganizationsRequest(redacted)")
}
func (MFAPasswordListOrganizationsRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (MFAPasswordListOrganizationsRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
