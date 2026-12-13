package organization_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

type mfaOrganizationSessionReader struct {
	observation session.SessionObservation
	reads       int
}

func (r *mfaOrganizationSessionReader) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	r.reads++
	return r.observation, nil
}

func removeMFAOrganizationSessionEvidence(t *testing.T, reader *mfaOrganizationSessionReader) {
	t.Helper()
	spec, err := reader.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Factor = session.OptionalAuthorityBinding{}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.Purpose = "session-issue"
	reader.observation.Session, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	reader.observation.Current = spec.Authority
}

// This synthetic fixture exercises core defensive admission, not genuine
// password/factor completion or the native PostgreSQL session authority.
func mfaOrganizationListFixture(t *testing.T) (*organization.MFAPasswordReader, organization.MFAPasswordListOrganizationsRequest, *policyClock, *policyOwner, *recordingPolicy, *mfaOrganizationSessionReader) {
	t.Helper()
	var observed *policyReader
	_, authentication, clock, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(r *policyReader, owner *policyOwner) organization.Repository {
		observed = r
		return owner
	})
	spec, err := observed.observation.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, err := spec.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	spec.Authentication.Proof.ID = "AwMDAwMDAwMDAwMDAwMDAw"
	spec.Authentication.Proof.Purpose = "identity.password.mfa-primary"
	remember, err := spec.Remember.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{
		CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: identity.CommandID(spec.Authentication.Proof.ID),
		ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1},
		Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1,
		FactorAuthorityVersion: 1, ContinuationVersion: 1, Remember: remember,
		VerifiedAt: spec.IssuedAt, ValidUntil: spec.Authentication.Proof.ExpiresAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFA(spec, factor)
	if err != nil {
		t.Fatal(err)
	}
	reader := &mfaOrganizationSessionReader{observation: observed.observation}
	reader.observation.Session, reader.observation.Current = record, spec.Authority
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	service, err := organization.NewMFAPasswordReader(sessions, owner, policy, organization.Config{Clock: clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(authentication.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []organization.ID{"a", "b", "c"} {
		org, member := owner.view.Organization, owner.view.Actor
		org.ID, org.Slug, org.Name = id, string(id), "Organization "+string(id)
		member.OrganizationID = id
		owner.organizations = append(owner.organizations, organization.OrganizationListEntry{Organization: org, Member: member})
	}
	return service, organization.MFAPasswordListOrganizationsRequest{TenantID: authentication.TenantID, Credential: credential, Limit: 1, CorrelationID: "mfa-self-list"}, clock, owner, policy, reader
}

func TestMFAPasswordListOrganizationsUsesCurrentSelfAndVisibleCursor(t *testing.T) {
	s, request, _, owner, policy, sessions := mfaOrganizationListFixture(t)
	policy.beforeReturn = func() {
		policy.outcome = authorization.Allow
		if policy.last.Request.Resource.ID == "b" {
			policy.outcome = authorization.Deny
		}
	}
	first, err := s.ListOrganizations(t.Context(), request)
	if err != nil || len(first.Organizations) != 1 || first.Organizations[0].ID != "a" || first.NextCursor == "" {
		t.Fatal("first visible self page", err)
	}
	if owner.listQuery.TenantID != request.TenantID || owner.listQuery.ActorID != "actor" || owner.listQuery.MaximumRows != 100 || sessions.reads != 2 || owner.writes != 0 {
		t.Fatal("self scope, bounded scan, final authentication or read-only contract changed")
	}
	request.Cursor = first.NextCursor
	second, err := s.ListOrganizations(t.Context(), request)
	if err != nil || len(second.Organizations) != 1 || second.Organizations[0].ID != "c" || second.NextCursor != "" {
		t.Fatal("visible continuation", err)
	}
	first.Organizations[0].Name = "caller mutation"
	if owner.organizations[0].Organization.Name == "caller mutation" {
		t.Fatal("result aliases storage")
	}
}

func TestMFAPasswordListOrganizationsWithholdsLateWithdrawal(t *testing.T) {
	for _, variant := range []string{"revoked-session", "factor-authority", "missing-factor", "membership", "policy", "original-freshness", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			s, request, clock, owner, policy, sessions := mfaOrganizationListFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			policy.beforeReturn = func() {
				switch variant {
				case "revoked-session":
					sessions.observation.Active = false
				case "factor-authority":
					vector, _ := sessions.observation.Current.Bindings()
					vector.Factor.Binding.Version++
					sessions.observation.Current, _ = session.NewAuthoritySnapshot(vector)
				case "missing-factor":
					removeMFAOrganizationSessionEvidence(t, sessions)
				case "membership":
					owner.organizations[0].Member.Active = false
				case "policy":
					if policy.calls > 3 {
						policy.outcome = authorization.Deny
					}
				case "canceled":
					cancel()
				}
			}
			if variant == "original-freshness" {
				owner.beforeListReturn = func() {
					if owner.listReads == 2 {
						clock.now = clock.now.Add(20 * time.Second)
					}
				}
			}
			want := organization.ErrForbidden
			if variant == "canceled" {
				want = context.Canceled
			}
			got, err := s.ListOrganizations(ctx, request)
			if !errors.Is(err, want) || len(got.Organizations) != 0 || got.NextCursor != "" {
				t.Fatal("late withdrawal disclosed a page", err)
			}
		})
	}
}

func TestMFAPasswordListOrganizationsRejectsInvalidAndNonMFAAdmission(t *testing.T) {
	for _, variant := range []string{"bearer", "empty-credential", "tenant", "limit-zero", "limit-over", "cursor", "correlation", "single-factor", "canceled"} {
		t.Run(variant, func(t *testing.T) {
			s, request, _, owner, _, sessions := mfaOrganizationListFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			want := organization.ErrInvalidInput
			switch variant {
			case "bearer":
				token, _ := session.NewToken(32)
				request.Credential, _ = session.NewCredential(session.CredentialBearer, token)
				want = organization.ErrForbidden
			case "empty-credential":
				request.Credential = session.Credential{}
				want = organization.ErrForbidden
			case "tenant":
				request.TenantID = ""
			case "limit-zero":
				request.Limit = 0
			case "limit-over":
				request.Limit = 201
			case "cursor":
				request.Cursor = "invalid"
			case "correlation":
				request.CorrelationID = ""
			case "single-factor":
				removeMFAOrganizationSessionEvidence(t, sessions)
				want = organization.ErrForbidden
			case "canceled":
				cancel()
				want = context.Canceled
			}
			got, err := s.ListOrganizations(ctx, request)
			if !errors.Is(err, want) || len(got.Organizations) != 0 || got.NextCursor != "" || owner.listReads != 0 || owner.writes != 0 {
				t.Fatal("invalid admission reached organization storage", err)
			}
		})
	}
	var zero *organization.MFAPasswordReader
	if _, err := zero.ListOrganizations(t.Context(), organization.MFAPasswordListOrganizationsRequest{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil reader admitted listing", err)
	}
	s, request, _, _, _, _ := mfaOrganizationListFixture(t)
	if _, err := s.ListOrganizations(nil, request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("nil context admitted listing", err)
	}
}

func TestMFAPasswordListOrganizationsRequestRedactsCredentialScope(t *testing.T) {
	r := organization.MFAPasswordListOrganizationsRequest{TenantID: "private-scope-marker", Cursor: "private-scope-marker", CorrelationID: "private-scope-marker"}
	if strings.Contains(fmt.Sprintf("%+v", r), "private-scope-marker") {
		t.Fatal("formatting disclosed credential scope")
	}
	if _, err := json.Marshal(r); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("serialization accepted runtime authority", err)
	}
	if _, err := r.MarshalText(); !errors.Is(err, organization.ErrSensitiveSerialization) {
		t.Fatal("text serialization accepted runtime authority", err)
	}
}
