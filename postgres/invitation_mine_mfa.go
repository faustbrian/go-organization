package postgres

import (
	"context"
	"fmt"
	"io"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

// MFAPasswordInvitationReader borrows an invitation service's original primary,
// current recipient repository and policy, with separately selected genuine
// password/MFA session admission. It exposes no invitation mutation, proof,
// delivery, session issuance or organization-membership operation. Collaborators
// must outlive concurrent reads; there are no owned workers or caches.
type MFAPasswordInvitationReader struct {
	root *organization.InvitationService
}

// WithMFAPasswordListMine returns a read-only recipient-list handle without
// changing the original service's bearer or mutation profiles. Session must
// retain the original native session schema and exact directory/password
// profile, including global authority, namespace and audience. Validation is
// trusted startup configuration, not request input or a caller session reader.
//
// The selector constructs the existing selected native MFA owner on this
// service's own primary pool. It reuses the actual InvitationRepository and
// non-consuming capability verifier; no IO, signing, migration, transaction,
// invocation authority or synthetic freshness is created. Install the selected
// native session/password/MFA histories before using the returned handle.
func (s *InvitationService) WithMFAPasswordListMine(c sessionpg.SessionServiceConfig) (*MFAPasswordInvitationReader, error) {
	if s == nil || s.root == nil || s.repository == nil || s.repository.organizations == nil ||
		!s.matchesMFAPasswordInvitationSession(c) {
		return nil, organization.ErrInvalidInput
	}
	profile := c.Profile
	sessions, err := sessionpg.NewSelectedSessionService(s.repository.organizations.pool, sessionpg.SelectedSessionServiceConfig{
		Repository: c.Repository,
		Validation: c.Validation,
		Admission:  sessionpg.SelectedSessionAdmissionConfig{MFAPassword: &profile},
	})
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	base, err := organization.NewService(sessions, s.repository.organizations, s.config.Authorization, s.config.Core)
	if err != nil {
		return nil, err
	}
	verifier, err := capability.NewService(s.config.Issuer.Crypto)
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	root, err := organization.NewInvitationService(base, s.repository, verifier, s.config.Invitation)
	if err != nil {
		return nil, err
	}
	return &MFAPasswordInvitationReader{root: root}, nil
}

func (s *InvitationService) matchesMFAPasswordInvitationSession(c sessionpg.SessionServiceConfig) bool {
	return c.Profile == s.config.Admission.Profile && c.Repository.Schema == s.config.Admission.Session.Schema &&
		c.Profile.AuthenticationMethod == "password" && c.Profile.CredentialKind == identity.CredentialPassword && c.Profile.CredentialOwner == "identity/password"
}

// ListMine authenticates the exact completed password/MFA cookie recipient,
// then delegates the current directory/page, self policy and original-expiry
// rechecks to the shared root listing. No organization membership is required.
func (s *MFAPasswordInvitationReader) ListMine(ctx context.Context, r organization.MFAPasswordInvitationListMineRequest) (organization.InvitationListMineResult, error) {
	if s == nil || s.root == nil {
		return organization.InvitationListMineResult{}, organization.ErrInvalidInput
	}
	return s.root.ListMineMFAPassword(ctx, r)
}

func (MFAPasswordInvitationReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "organization.postgres.MFAPasswordInvitationReader(redacted)")
}
func (MFAPasswordInvitationReader) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
func (MFAPasswordInvitationReader) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
