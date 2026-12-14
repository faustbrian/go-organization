package postgres

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

func TestMFAPasswordInvitationReaderRequiresExactOriginalSessionProfile(t *testing.T) {
	profile := sessionpg.IdentifierAdmissionConfig{GlobalAuthorityID: "deployment", PolicyNamespace: "users", Audience: "invitation-session",
		AuthenticationMethod: "password", CredentialKind: identity.CredentialPassword, CredentialOwner: "identity/password"}
	s := &InvitationService{config: InvitationServiceConfig{Admission: ContributorConfig{Session: sessionpg.Config{Schema: "session_store"}, Profile: profile}}}
	config := sessionpg.SessionServiceConfig{Repository: s.config.Admission.Session, Profile: profile}
	if !s.matchesMFAPasswordInvitationSession(config) {
		t.Fatal("the exact original native session profile was rejected")
	}
	for name, edit := range map[string]func(*sessionpg.SessionServiceConfig){
		"schema":           func(c *sessionpg.SessionServiceConfig) { c.Repository.Schema = "other_sessions" },
		"global-authority": func(c *sessionpg.SessionServiceConfig) { c.Profile.GlobalAuthorityID = "other-deployment" },
		"namespace":        func(c *sessionpg.SessionServiceConfig) { c.Profile.PolicyNamespace = "other-users" },
		"audience":         func(c *sessionpg.SessionServiceConfig) { c.Profile.Audience = "other-audience" },
		"method":           func(c *sessionpg.SessionServiceConfig) { c.Profile.AuthenticationMethod = "email-otp" },
		"credential-kind":  func(c *sessionpg.SessionServiceConfig) { c.Profile.CredentialKind = identity.CredentialPasskey },
		"credential-owner": func(c *sessionpg.SessionServiceConfig) { c.Profile.CredentialOwner = "identity/passkey" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := config
			edit(&changed)
			if s.matchesMFAPasswordInvitationSession(changed) {
				t.Fatal("an incompatible session profile acquired the original invitation recipient read scope")
			}
		})
	}
}

func TestMFAPasswordInvitationReaderRejectsMissingNativeOwners(t *testing.T) {
	for _, owner := range []*InvitationService{nil, {}} {
		if reader, err := owner.WithMFAPasswordListMine(sessionpg.SessionServiceConfig{}); reader != nil || !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("an uncomposed invitation owner supplied an MFA recipient reader", err)
		}
	}
	for _, reader := range []*MFAPasswordInvitationReader{nil, {}} {
		if result, err := reader.ListMine(t.Context(), organization.MFAPasswordInvitationListMineRequest{}); !errors.Is(err, organization.ErrInvalidInput) || len(result.Invitations) != 0 || result.NextCursor != "" {
			t.Fatal("a missing native MFA owner disclosed recipient metadata", err)
		}
	}
}

func TestMFAPasswordInvitationReaderRedactsBorrowedOwner(t *testing.T) {
	reader := MFAPasswordInvitationReader{}
	if got := fmt.Sprintf("%+v", reader); got != "organization.postgres.MFAPasswordInvitationReader(redacted)" || strings.Contains(got, "root:") {
		t.Fatal("implicit formatting exposed the borrowed native owner")
	}
	if _, err := json.Marshal(reader); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("serialization accepted the native recipient reader")
	}
	if _, err := reader.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("text serialization accepted the native recipient reader")
	}
}
