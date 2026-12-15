package organization

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// MagicLinkListOrganizationsRequest selects the original native magic-link
// cookie and tenant, never a target user or active organization. Limit is
// 1..200; Cursor is empty or an unchanged returned tenant/subject/policy-bound
// locator. Credential custody is borrowed and never converted to bearer.
type MagicLinkListOrganizationsRequest struct {
	TenantID      identity.TenantID
	Credential    session.Credential
	Cursor        OrganizationCursor
	Limit         uint32
	CorrelationID string
}

// ListOrganizations returns a bounded current-self page through exact native
// magic-link cookie admission. It retains current membership/policy filtering,
// cursor scope and original freshness checks, including exact credential
// revalidation after callbacks. No mutation, selection or fallback is performed.
func (s *MagicLinkReader) ListOrganizations(ctx context.Context, r MagicLinkListOrganizationsRequest) (ListOrganizationsResult, error) {
	if s == nil || s.core == nil {
		return ListOrganizationsResult{}, ErrInvalidInput
	}
	request := ListOrganizationsRequest{Authentication: Authentication{TenantID: r.TenantID}, Cursor: r.Cursor, Limit: r.Limit, CorrelationID: r.CorrelationID}
	return s.core.listOrganizations(ctx, request, func(ctx context.Context) (session.GetResult, identity.UserID, error) {
		return s.authenticate(ctx, r.TenantID, r.Credential)
	})
}

func (MagicLinkListOrganizationsRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.MagicLinkListOrganizationsRequest(redacted)")
}
func (MagicLinkListOrganizationsRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (MagicLinkListOrganizationsRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
