//go:build integration

package postgres_test

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// This reconstructs a complete native MagicLink record to prove read admission
// against real identifier/session/organization owners. It is not evidence of
// delivered link consumption or genuine browser-cookie issuance.
func magicLinkNativeReadFixture(t *testing.T) (*orgFixture, organizationpg.MagicLinkReaderConfig, session.Credential) {
	t.Helper()
	const schema = "organization_sessions"
	f := newOrgFixture(t,
		sessionpg.CSRFMigrationSource{Schema: schema, Version: 310},
		sessionpg.OTPMigrationSource{Schema: schema, Version: 311},
		sessionpg.CredentialContinuationMigrationSource{Schema: schema, Version: 312},
		sessionpg.MagicLinkMigrationSource{Schema: schema, Version: 313},
	)
	const tenant = "org-test-basic"
	for _, id := range []string{"a", "b"} {
		createListedOrganization(t, f, tenant, id, true)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at) VALUES('org-test-basic','member','magic-email','email','magic-member@example.test',true,true,1,2,1,clock_timestamp())`); err != nil {
		t.Fatal("verified identifier fixture", err)
	}
	repository, err := sessionpg.NewRepository(f.pool, sessionpg.Config{Schema: schema, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := repository.Get(f.ctx, tenant, "session-member")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := stored.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	spec.IssuedAt = now.Add(-2 * time.Minute)
	spec.Authentication = session.AuthenticationMetadata{Kind: session.AuthenticationMagicLink}
	metadataSpec := session.MagicLinkAuthenticationSpec{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", RequestCommandID: "AgICAgICAgICAgICAgICAg", CapabilityID: "original-magic-link-grant", IdentifierID: "magic-email", IdentifierVersion: 1, VerificationVersion: 1, AuthenticatedAt: now.Add(-3 * time.Minute), ValidUntil: now.Add(-time.Minute)}
	metadata, err := session.NewMagicLinkAuthentication(metadataSpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.NewSessionWithMagicLink(spec, metadata); err != nil {
		t.Fatal("complete MagicLink record fixture", err)
	}
	remember, _ := spec.Remember.Bindings()
	vector, _ := spec.Authority.Bindings()
	payload, err := json.Marshal(map[string]any{"Schema": 7, "SessionID": spec.SessionID, "FamilyID": spec.FamilyID, "TenantID": spec.TenantID, "UserID": spec.UserID, "Audience": spec.Audience, "Version": spec.Version, "FamilyVersion": spec.FamilyVersion, "Remember": remember, "Authority": vector, "Lookup": spec.Lookup, "Authentication": spec.Authentication, "IssuedAt": spec.IssuedAt, "LastActivityAt": spec.LastActivityAt, "MagicLink": metadataSpec})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization_sessions.sessions SET record=$1::jsonb WHERE tenant_id=$2 AND session_id='session-member'`, payload, tenant); err != nil {
		t.Fatal("persist complete MagicLink read fixture", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM identity.credential_references WHERE tenant_id='org-test-basic' AND user_id='member'`); err != nil {
		t.Fatal("passwordless read fixture", err)
	}
	token, err := session.ParseToken(f.auth(tenant, "member").Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	config := organizationpg.MagicLinkReaderConfig{Core: f.configuration.Core, Authorization: fixturePolicy{}, Session: sessionpg.MagicLinkSessionServiceConfig{
		Repository: sessionpg.Config{Schema: schema, MaximumDuration: time.Second},
		Profile:    sessionpg.MagicLinkAdmissionConfig{GlobalAuthorityID: "organization-tests", PolicyNamespace: "users", Audience: f.profile.Audience},
		Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: f.profile.Audience, Clock: clock.System{}, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{f.key}},
	}}
	return f, config, credential
}

func TestMagicLinkReaderNativeCurrentReadsAndOriginalProvenance(t *testing.T) {
	f, config, credential := magicLinkNativeReadFixture(t)
	reader, err := organizationpg.NewMagicLinkReader(f.pool, config)
	if err != nil {
		t.Fatal("native composition", err)
	}
	request := organization.MagicLinkReadRequest{TenantID: "org-test-basic", Credential: credential, OrganizationID: "a", CorrelationID: "native-magic-read"}
	var before string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record::text FROM organization_sessions.sessions WHERE tenant_id='org-test-basic' AND session_id='session-member'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	view, err := reader.Get(f.ctx, request)
	if err != nil || view.Actor.UserID != "member" || view.Organization.ID != "a" {
		t.Fatal("native MagicLink read denied live session after historical grant expiry", err)
	}
	request.Limit = 1
	view, err = reader.ListMembers(f.ctx, request)
	if err != nil || len(view.Members) != 1 || view.Members[0].UserID != "member" {
		t.Fatal("native bounded member page", err)
	}
	list := organization.MagicLinkListOrganizationsRequest{TenantID: request.TenantID, Credential: credential, Limit: 1, CorrelationID: "native-magic-list"}
	first, err := reader.ListOrganizations(f.ctx, list)
	if err != nil || len(first.Organizations) != 1 || first.Organizations[0].ID != "a" || first.NextCursor == "" {
		t.Fatal("native current-self first page", err)
	}
	list.Cursor = first.NextCursor
	restarted, err := organizationpg.NewMagicLinkReader(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	second, err := restarted.ListOrganizations(f.ctx, list)
	if err != nil || len(second.Organizations) != 1 || second.Organizations[0].ID != "b" || second.NextCursor != "" {
		t.Fatal("native reconstructed reader continuation", err)
	}
	var after string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT record::text FROM organization_sessions.sessions WHERE tenant_id='org-test-basic' AND session_id='session-member'`).Scan(&after); err != nil || after != before {
		t.Fatal("reads changed original MagicLink session or provenance", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.identifiers SET verification_version=2 WHERE tenant_id='org-test-basic' AND identifier_id='magic-email'`); err != nil {
		t.Fatal(err)
	}
	request.Limit = 0
	if view, err := restarted.Get(f.ctx, request); !errors.Is(err, organization.ErrForbidden) || view.Organization.ID != "" {
		t.Fatal("withdrawn original verified email disclosed organization", err)
	}
	list.Cursor = ""
	if page, err := restarted.ListOrganizations(f.ctx, list); !errors.Is(err, organization.ErrForbidden) || len(page.Organizations) != 0 {
		t.Fatal("withdrawn original verified email listed organizations", err)
	}
}

func TestMagicLinkReaderNativeRejectsOtherCookieProfileAndMembershipWithdrawal(t *testing.T) {
	f, config, credential := magicLinkNativeReadFixture(t)
	reader, err := organizationpg.NewMagicLinkReader(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	request := organization.MagicLinkReadRequest{TenantID: "org-test-basic", Credential: credential, OrganizationID: "a", CorrelationID: "native-magic-denial"}
	token, err := session.ParseToken(f.auth("org-test-basic", "owner").Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	request.Credential, err = session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	if view, err := reader.Get(f.ctx, request); !errors.Is(err, organization.ErrForbidden) || view.Organization.ID != "" {
		t.Fatal("password cookie entered MagicLink profile", err)
	}
	request.Credential = credential
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.memberships SET state='removed',version=version+1 WHERE tenant_id='org-test-basic' AND organization_id='a' AND user_id='member'`); err != nil {
		t.Fatal(err)
	}
	if view, err := reader.Get(f.ctx, request); !errors.Is(err, organization.ErrForbidden) || view.Organization.ID != "" {
		t.Fatal("removed member disclosed organization", err)
	}
	page, err := reader.ListOrganizations(f.ctx, organization.MagicLinkListOrganizationsRequest{TenantID: request.TenantID, Credential: credential, Limit: 100, CorrelationID: "native-magic-membership"})
	if err != nil || len(page.Organizations) != 1 || page.Organizations[0].ID != "b" {
		t.Fatal("current membership removal not reflected in MagicLink list", err)
	}
}
