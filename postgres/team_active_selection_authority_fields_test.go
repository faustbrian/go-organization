package postgres

import (
	"errors"
	"math"
	"reflect"
	"slices"
	"testing"
	"time"

	proof "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

const testActiveTeamAuthorityPrefix = "organization.active-team-authority."

// Pure original-session mapping is not sign-in, CSRF or membership admission.
func activeTeamAuthorityFieldSpec(t *testing.T, clear bool, authorityFields []identity.FeatureField) (identity.FeatureCommandSpec, session.ActiveTeamSelection) {
	t.Helper()
	issued := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: time.Minute, FreshFor: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	bind := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	vector, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: bind("global"), Tenant: bind("tenant"), User: bind("user"), Identifier: bind("identifier"), Credential: bind("credential"), SessionFamily: bind("family"), Session: bind("session"), Authorization: bind("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := token.Digest(key, "tenant")
	if err != nil {
		t.Fatal(err)
	}
	source, err := session.NewSession(session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant", UserID: "user", Audience: "organization-test", Version: 1, FamilyVersion: 1, Remember: remember, Authority: vector, Lookup: digest, IssuedAt: issued, LastActivityAt: issued, Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: proof.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant", Subject: "user", Method: "password", Assurance: proof.AssuranceSingleFactor, Purpose: "session-issue", Audience: "organization-test", IssuedAt: issued.Add(-time.Second), ExpiresAt: issued.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	op := session.TeamSelectionOperation()
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding := identity.CommandBinding{CommandID: commandID, TenantID: "tenant", UserID: "user", ActorKind: authorization.SubjectUser, ActorID: "user", RecordID: "session-a", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "team-selection", PolicyVersion: 1, CorrelationID: "team-selection-fields"}
	selection := session.ActiveTeamSelection{TenantID: "tenant", SessionID: "session-a", SessionVersion: 1, OrganizationID: "organization", TeamID: "team"}
	if clear {
		selection.OrganizationID, selection.TeamID = "", ""
	}
	command, err := session.NewTeamSelectionCommand(binding, source, selection)
	if err != nil {
		t.Fatal("construct original structural team selection", err)
	}
	fields, err := sessionpg.TeamSelectionFields(command, issued.Add(time.Second), 7)
	if err != nil {
		t.Fatal(err)
	}
	fields = append(fields, authorityFields...)
	return identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields}, selection
}

func TestActiveTeamSelectionAuthorityFieldsRoundTripExactScopeAndEpochs(t *testing.T) {
	for _, fullWidth := range []bool{false, true} {
		observed := activeTeamSelectionAuthoritySnapshot()
		if fullWidth {
			observed.Organization.Version = math.MaxUint64
			observed.OrganizationMember.Version, observed.OrganizationMember.AuthorizationVersion = math.MaxUint64, math.MaxUint64
			observed.Team.Version, observed.TeamMember.Version, observed.TeamMember.OrganizationMemberVersion = math.MaxUint64, math.MaxUint64, math.MaxUint64
		}
		observed.Organization.Name, observed.Organization.Slug, observed.Team.Name = "Organization presentation", "organization-slug", "Team presentation"
		fields, err := activeTeamSelectionAuthorityFields(observed)
		if err != nil || len(fields) != 6 {
			t.Fatal("complete observed local authority was not mapped", err)
		}
		spec, selection := activeTeamAuthorityFieldSpec(t, false, fields)
		// Common frozen intent belongs to its own owner, not this namespace.
		spec.Fields = append(spec.Fields,
			identity.FeatureField{Name: "organization.active-team-incumbent.preference-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
			identity.FeatureField{Name: "organization.active-team-incumbent.organization-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "old-organization"}},
			identity.FeatureField{Name: "organization.active-team-incumbent.team-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "old-team"}},
		)
		slices.Reverse(spec.Fields)
		before := slices.Clone(spec.Fields)
		got, err := decodeActiveTeamSelectionAuthority(spec, selection)
		want := observed
		want.Organization.Name, want.Organization.Slug, want.Team.Name = "", "", ""
		if err != nil || got != want || !reflect.DeepEqual(spec.Fields, before) {
			t.Fatal("codec changed authority, original common fields or presentation boundary", err)
		}
	}
}

func TestActiveTeamSelectionAuthorityFieldsClearHasNoAuthority(t *testing.T) {
	fields, err := activeTeamSelectionAuthorityFields(ActiveTeamSelection{})
	if err != nil || len(fields) != 0 {
		t.Fatal("clear manufactured membership fields", err)
	}
	spec, selection := activeTeamAuthorityFieldSpec(t, true, fields)
	got, err := decodeActiveTeamSelectionAuthority(spec, selection)
	if err != nil || got != (ActiveTeamSelection{}) || validActiveTeamSelectionAuthority(got) {
		t.Fatal("clear manufactured a usable membership snapshot", err)
	}
	spec.Fields = append(spec.Fields, identity.FeatureField{Name: testActiveTeamAuthorityPrefix + "member-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 5}})
	if got, err := decodeActiveTeamSelectionAuthority(spec, selection); !errors.Is(err, organization.ErrInvalidInput) || got != (ActiveTeamSelection{}) {
		t.Fatal("clear accepted membership authority", err)
	}
}

func TestActiveTeamSelectionAuthorityFieldsRejectsIncompatibleObservation(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*ActiveTeamSelection)
	}{
		{"old-incarnation", func(e *ActiveTeamSelection) { e.TeamMember.OrganizationMemberVersion-- }},
		{"inactive-member", func(e *ActiveTeamSelection) { e.OrganizationMember.Active = false }},
		{"foreign-team", func(e *ActiveTeamSelection) { e.Team.OrganizationID = "other" }},
		{"zero-epoch", func(e *ActiveTeamSelection) { e.OrganizationMember.AuthorizationVersion = 0 }},
		{"partial-clear", func(e *ActiveTeamSelection) { e.Team.ID = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observed := activeTeamSelectionAuthoritySnapshot()
			tc.edit(&observed)
			if fields, err := activeTeamSelectionAuthorityFields(observed); !errors.Is(err, organization.ErrInvalidInput) || fields != nil {
				t.Fatal("incompatible observation entered immutable command fields", err)
			}
		})
	}
}

func TestActiveTeamSelectionAuthorityFieldsRejectsMalformedOwnedFields(t *testing.T) {
	fields, err := activeTeamSelectionAuthorityFields(activeTeamSelectionAuthoritySnapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, original := range fields {
		for _, change := range []string{"missing", "wrong-kind", "invalid-value"} {
			t.Run(original.Name+"/"+change, func(t *testing.T) {
				changed := slices.Clone(fields)
				for i, field := range changed {
					if field.Name != original.Name {
						continue
					}
					switch change {
					case "missing":
						changed = append(changed[:i], changed[i+1:]...)
					case "wrong-kind":
						changed[i].Value = identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}
					case "invalid-value":
						changed[i].Value.Uint64 = 0
						if field.Value.Kind == identity.FeatureText {
							changed[i].Value.Text = "unknown-role"
						}
					}
					break
				}
				spec, selection := activeTeamAuthorityFieldSpec(t, false, changed)
				if got, err := decodeActiveTeamSelectionAuthority(spec, selection); !errors.Is(err, organization.ErrInvalidInput) || got != (ActiveTeamSelection{}) {
					t.Fatal("malformed authority field accepted", err)
				}
			})
		}
	}
	for _, change := range []string{"extra-own-field", "duplicate", "inactive-scalar"} {
		t.Run(change, func(t *testing.T) {
			changed := slices.Clone(fields)
			switch change {
			case "extra-own-field":
				changed = append(changed, identity.FeatureField{Name: testActiveTeamAuthorityPrefix + "permission", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
			case "duplicate":
				changed = append(changed, changed[0])
			case "inactive-scalar":
				changed[0].Value.Bool = true
			}
			spec, selection := activeTeamAuthorityFieldSpec(t, false, changed)
			if got, err := decodeActiveTeamSelectionAuthority(spec, selection); !errors.Is(err, organization.ErrInvalidInput) || got != (ActiveTeamSelection{}) {
				t.Fatal("noncanonical owned field set accepted", err)
			}
		})
	}
}

func TestActiveTeamSelectionAuthorityFieldsRequiresExactOriginalSelection(t *testing.T) {
	fields, err := activeTeamSelectionAuthorityFields(activeTeamSelectionAuthoritySnapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*identity.FeatureCommandSpec, *session.ActiveTeamSelection)
	}{
		{"operation", func(s *identity.FeatureCommandSpec, _ *session.ActiveTeamSelection) {
			s.Operation = organization.CreateTeam.Descriptor()
		}},
		{"tenant", func(_ *identity.FeatureCommandSpec, s *session.ActiveTeamSelection) { s.TenantID = "other" }},
		{"organization", func(_ *identity.FeatureCommandSpec, s *session.ActiveTeamSelection) { s.OrganizationID = "other" }},
		{"team", func(_ *identity.FeatureCommandSpec, s *session.ActiveTeamSelection) { s.TeamID = "other" }},
		{"session", func(_ *identity.FeatureCommandSpec, s *session.ActiveTeamSelection) { s.SessionID = "other" }},
		{"session-generation", func(_ *identity.FeatureCommandSpec, s *session.ActiveTeamSelection) { s.SessionVersion++ }},
		{"actor", func(s *identity.FeatureCommandSpec, _ *session.ActiveTeamSelection) { s.Binding.ActorID = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, selection := activeTeamAuthorityFieldSpec(t, false, fields)
			tc.edit(&spec, &selection)
			if got, err := decodeActiveTeamSelectionAuthority(spec, selection); !errors.Is(err, organization.ErrInvalidInput) || got != (ActiveTeamSelection{}) {
				t.Fatal("membership was rebound away from original validated session selection", err)
			}
		})
	}
}
