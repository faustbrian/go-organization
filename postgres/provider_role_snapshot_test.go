package postgres

import (
	"bytes"
	"errors"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func nativeRoleSnapshotFixture(t *testing.T) (organization.ProviderRoleGrantInput, organization.CredentialAuthorityObservation) {
	t.Helper()
	at := time.Unix(100, 0).UTC()
	evidence, err := organization.NewOAuth2ProviderRoleSnapshot(organization.OAuth2ProviderRoleSnapshotSpec{EndpointContractID: "selected-role-endpoint-v1", PolicyVersion: 7, SnapshotAt: at.Add(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	scope := organization.ProviderRoleGrantScope{TenantID: "tenant", OrganizationID: "org", UserID: "member", ProviderID: "enterprise"}
	input := organization.ProviderRoleGrantInput{Scope: scope, MemberVersion: 3, MappingVersion: 5,
		OriginalFlowStartedAt: at, TimeEvidence: evidence, RoleIDs: []organization.ID{"reader"}}
	member := organization.CredentialAuthorityObservation{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, Version: 11, CredentialVersion: 2,
		Actor:         organization.Member{TenantID: scope.TenantID, OrganizationID: scope.OrganizationID, UserID: scope.UserID, Role: organization.RoleMember, Version: 3, AuthorizationVersion: 12, Active: true},
		ReadStartedAt: at.Add(2 * time.Second), VerifiedAt: at.Add(3 * time.Second), ValidUntil: at.Add(22 * time.Second)}
	return input, member
}

func TestOAuth2ProviderRoleSnapshotUpdateBindsExactIntent(t *testing.T) {
	input, member := nativeRoleSnapshotFixture(t)
	prepare := func(input organization.ProviderRoleGrantInput, member organization.CredentialAuthorityObservation, generation, expected uint64) OAuth2ProviderRoleSnapshotUpdate {
		t.Helper()
		grants, err := organization.NewOAuth2ProviderRoleGrantSet(input)
		if err != nil {
			t.Fatal(err)
		}
		update, err := NewOAuth2ProviderRoleSnapshotUpdate(grants, member, generation, expected)
		if err != nil {
			t.Fatal(err)
		}
		return update
	}
	update := prepare(input, member, 9, member.Version+1)
	field, err := update.Field()
	if err != nil || field.Name != "organization.sso-oauth2-provider-role-snapshot" || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) != 32 || update.ExpectedOrganizationVersion() != 12 {
		t.Fatal("selected snapshot lost its distinct exact intent", err)
	}
	field.Value.Bytes[0] ^= 1
	base, err := update.Field()
	if err != nil || bytes.Equal(base.Value.Bytes, field.Value.Bytes) {
		t.Fatal("intent projection mutated the retained snapshot", err)
	}
	for _, test := range []struct {
		name string
		edit func(*organization.ProviderRoleGrantInput)
	}{
		{"contract", func(x *organization.ProviderRoleGrantInput) {
			value, _ := x.TimeEvidence.(organization.OAuth2ProviderRoleSnapshot).Value()
			value.EndpointContractID = "other-contract"
			x.TimeEvidence, _ = organization.NewOAuth2ProviderRoleSnapshot(value)
		}},
		{"policy", func(x *organization.ProviderRoleGrantInput) {
			value, _ := x.TimeEvidence.(organization.OAuth2ProviderRoleSnapshot).Value()
			value.PolicyVersion++
			x.TimeEvidence, _ = organization.NewOAuth2ProviderRoleSnapshot(value)
		}},
		{"snapshot time", func(x *organization.ProviderRoleGrantInput) {
			value, _ := x.TimeEvidence.(organization.OAuth2ProviderRoleSnapshot).Value()
			value.SnapshotAt = value.SnapshotAt.Add(time.Second)
			x.TimeEvidence, _ = organization.NewOAuth2ProviderRoleSnapshot(value)
		}},
		{"original flow", func(x *organization.ProviderRoleGrantInput) {
			x.OriginalFlowStartedAt = x.OriginalFlowStartedAt.Add(time.Microsecond)
		}},
		{"withdrawal", func(x *organization.ProviderRoleGrantInput) { x.RoleIDs = []organization.ID{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			next := input
			test.edit(&next)
			changed, err := prepare(next, member, 9, 12).Field()
			if err != nil || bytes.Equal(changed.Value.Bytes, base.Value.Bytes) {
				t.Fatal("changed snapshot retained the same native intent", err)
			}
		})
	}
	var repository *Repository
	var forbidden identity.ForbiddenError
	if err := repository.ApplyOAuth2ProviderRoleSnapshotUpdate(t.Context(), kernel.Work{}, nil, identity.Command{}, update); !errors.As(err, &forbidden) {
		t.Fatal("snapshot update bypassed the original registered native owner", err)
	}
}

func TestOAuth2ProviderRoleSnapshotUpdateRejectsInvalidPreparation(t *testing.T) {
	input, member := nativeRoleSnapshotFixture(t)
	grants, err := organization.NewOAuth2ProviderRoleGrantSet(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []uint64{0, member.Version - 1, member.Version + 2, math.MaxUint64} {
		if update, err := NewOAuth2ProviderRoleSnapshotUpdate(grants, member, 9, expected); !errors.Is(err, organization.ErrInvalidInput) || update != (OAuth2ProviderRoleSnapshotUpdate{}) {
			t.Fatal("unrelated aggregate version admitted", err)
		}
	}
	if update, err := NewOAuth2ProviderRoleSnapshotUpdate(organization.OAuth2ProviderRoleGrantSet{}, member, 9, 11); !errors.Is(err, organization.ErrInvalidInput) || update != (OAuth2ProviderRoleSnapshotUpdate{}) {
		t.Fatal("zero selected grant admitted", err)
	}
	if _, err := (OAuth2ProviderRoleSnapshotUpdate{}).Field(); !errors.Is(err, organization.ErrInvalidInput) || (OAuth2ProviderRoleSnapshotUpdate{}).ExpectedOrganizationVersion() != 0 {
		t.Fatal("zero selected update exposed intent", err)
	}
}

func TestProviderRoleSnapshotMigrationIsForwardOnlyAndSplit(t *testing.T) {
	for _, source := range []ProviderRoleSnapshotMigrationSource{{}, {Version: 301}, {Version: 301, ValidationVersion: 301}, {Version: 302, ValidationVersion: 301}, {Version: math.MaxInt64, ValidationVersion: math.MaxInt64 + 1}} {
		if steps, err := source.Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) || len(steps) != 0 {
			t.Fatal("invalid snapshot migration order admitted", err)
		}
	}
	steps, err := (ProviderRoleSnapshotMigrationSource{Version: 301, ValidationVersion: 302}).Load(t.Context())
	if err != nil || len(steps) != 2 || steps[0].Version() != 301 || steps[1].Version() != 302 || steps[0].DownSQL() != "" || steps[1].DownSQL() != "" {
		t.Fatal("snapshot schema did not retain separate expansion/validation", err)
	}
}
