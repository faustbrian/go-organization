package organization_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	organization "github.com/faustbrian/go-organization"
)

func roleSnapshotInput() organization.ProviderRoleGrantInput {
	return organization.ProviderRoleGrantInput{
		Scope:         organization.ProviderRoleGrantScope{TenantID: "tenant", OrganizationID: "org", UserID: "member", ProviderID: "provider-a"},
		MemberVersion: 2, MappingVersion: 5, OriginalFlowStartedAt: time.Unix(100, 0).UTC(), RoleIDs: []organization.ID{"reader"},
	}
}

func roleSnapshot(t *testing.T, at time.Time, contract organization.ID, version uint64) organization.OAuth2ProviderRoleSnapshot {
	t.Helper()
	evidence, err := organization.NewOAuth2ProviderRoleSnapshot(organization.OAuth2ProviderRoleSnapshotSpec{EndpointContractID: contract, PolicyVersion: version, SnapshotAt: at})
	if err != nil {
		t.Fatal("synthetic selected snapshot configuration failed", err)
	}
	return evidence
}

func TestOAuth2ProviderRoleSnapshotCanonicalImmutableValue(t *testing.T) {
	at := time.Unix(101, 0).In(time.FixedZone("synthetic-offset", 3600))
	input := organization.OAuth2ProviderRoleSnapshotSpec{EndpointContractID: "selected-role-endpoint-v1", PolicyVersion: 7, SnapshotAt: at}
	evidence, err := organization.NewOAuth2ProviderRoleSnapshot(input)
	if err != nil {
		t.Fatal(err)
	}
	want := input
	want.SnapshotAt = want.SnapshotAt.UTC()
	input.EndpointContractID = "changed"
	value, valid := evidence.Value()
	if !valid || value != want || value.SnapshotAt.Location() != time.UTC {
		t.Fatal("snapshot did not preserve the exact canonical contract and time")
	}
	value.PolicyVersion++
	value, _ = evidence.Value()
	if value != want || evidence != roleSnapshot(t, want.SnapshotAt, want.EndpointContractID, want.PolicyVersion) {
		t.Fatal("snapshot value was mutable or noncanonical")
	}
	if _, valid := (organization.OAuth2ProviderRoleSnapshot{}).Value(); valid {
		t.Fatal("zero snapshot was valid")
	}
	for _, at := range []time.Time{time.Unix(1, 0).UTC(), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)} {
		_ = roleSnapshot(t, at, want.EndpointContractID, 1)
	}
}

func TestOAuth2ProviderRoleSnapshotRejectsInvalidContractAndTime(t *testing.T) {
	base := organization.OAuth2ProviderRoleSnapshotSpec{EndpointContractID: "selected-role-endpoint-v1", PolicyVersion: 7, SnapshotAt: time.Unix(101, 0).UTC()}
	for _, test := range []struct {
		name string
		edit func(*organization.OAuth2ProviderRoleSnapshotSpec)
	}{
		{"missing contract", func(x *organization.OAuth2ProviderRoleSnapshotSpec) { x.EndpointContractID = "" }},
		{"invalid contract", func(x *organization.OAuth2ProviderRoleSnapshotSpec) { x.EndpointContractID = "role endpoint" }},
		{"missing policy", func(x *organization.OAuth2ProviderRoleSnapshotSpec) { x.PolicyVersion = 0 }},
		{"missing time", func(x *organization.OAuth2ProviderRoleSnapshotSpec) { x.SnapshotAt = time.Time{} }},
		{"epoch is not positive", func(x *organization.OAuth2ProviderRoleSnapshotSpec) { x.SnapshotAt = time.Unix(0, 0) }},
		{"negative time", func(x *organization.OAuth2ProviderRoleSnapshotSpec) { x.SnapshotAt = time.Unix(-1, 0) }},
		{"fractional second", func(x *organization.OAuth2ProviderRoleSnapshotSpec) { x.SnapshotAt = x.SnapshotAt.Add(time.Nanosecond) }},
		{"microsecond is still fractional", func(x *organization.OAuth2ProviderRoleSnapshotSpec) {
			x.SnapshotAt = x.SnapshotAt.Add(time.Microsecond)
		}},
		{"year beyond storage", func(x *organization.OAuth2ProviderRoleSnapshotSpec) {
			x.SnapshotAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := base
			test.edit(&input)
			evidence, err := organization.NewOAuth2ProviderRoleSnapshot(input)
			if _, valid := evidence.Value(); !errors.Is(err, organization.ErrInvalidInput) || valid {
				t.Fatal("invalid snapshot evidence was admitted", err)
			}
		})
	}
}

type embeddedRoleTimeEvidence struct {
	organization.ProviderRoleTimeEvidence
}

func TestLegacyProviderRoleGrantSetRejectsOAuth2SnapshotProjection(t *testing.T) {
	input := roleSnapshotInput()
	input.TimeEvidence = roleSnapshot(t, time.Unix(101, 0).UTC(), "selected-role-endpoint-v1", 7)
	legacy, err := organization.NewProviderRoleGrantSet(input)
	if _, valid := legacy.Value(); !errors.Is(err, organization.ErrInvalidInput) || valid {
		t.Fatal("snapshot reached the legacy native grant projection with no issuer AssertedAt", err)
	}
}

func TestProviderRoleGrantConstructorsRequireTheirExactTimeVariant(t *testing.T) {
	snapshot := roleSnapshot(t, time.Unix(101, 0).UTC(), "selected-role-endpoint-v1", 7)
	var typedNil *organization.OAuth2ProviderRoleSnapshot
	for _, test := range []struct {
		name     string
		asserted time.Time
		evidence organization.ProviderRoleTimeEvidence
		issuer   bool
		snapshot bool
	}{
		{name: "legacy issuer", asserted: time.Unix(101, 1000).UTC(), issuer: true},
		{name: "selected OAuth2 snapshot", evidence: snapshot, snapshot: true},
		{name: "missing both"},
		{name: "mixed", asserted: time.Unix(101, 0).UTC(), evidence: snapshot},
		{name: "zero snapshot", evidence: organization.OAuth2ProviderRoleSnapshot{}},
		{name: "typed nil", evidence: typedNil},
		{name: "mutable pointer", evidence: &snapshot},
		{name: "embedded interface", evidence: embeddedRoleTimeEvidence{snapshot}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := roleSnapshotInput()
			input.AssertedAt, input.TimeEvidence = test.asserted, test.evidence
			set, err := organization.NewProviderRoleGrantSet(input)
			value, valid := set.Value()
			if test.issuer {
				if err != nil || !valid || value.TimeEvidence != nil || value.AssertedAt != test.asserted {
					t.Fatal("issuer evidence was changed or lost", err)
				}
			} else if !errors.Is(err, organization.ErrInvalidInput) || valid {
				t.Fatal("legacy issuer constructor admitted another evidence variant", err)
			}
			selected, err := organization.NewOAuth2ProviderRoleGrantSet(input)
			value, valid = selected.Value()
			if test.snapshot {
				if err != nil || !valid || value.TimeEvidence != test.evidence || !value.AssertedAt.IsZero() {
					t.Fatal("selected snapshot evidence was changed or lost", err)
				}
			} else if !errors.Is(err, organization.ErrInvalidInput) || valid {
				t.Fatal("snapshot constructor admitted another evidence variant", err)
			}
		})
	}
}

func TestProviderRoleGrantLegacyEncodingIsUnchanged(t *testing.T) {
	input := roleSnapshotInput()
	input.AssertedAt = time.Unix(101, 0).UTC()
	set, err := organization.NewProviderRoleGrantSet(input)
	if err != nil {
		t.Fatal(err)
	}
	value, _ := set.Value()
	wire, err := json.Marshal(value)
	const original = `{"Scope":{"TenantID":"tenant","OrganizationID":"org","UserID":"member","ProviderID":"provider-a"},"MemberVersion":2,"MappingVersion":5,"OriginalFlowStartedAt":"1970-01-01T00:01:40Z","AssertedAt":"1970-01-01T00:01:41Z","RoleIDs":["reader"]}`
	if err != nil || string(wire) != original {
		t.Fatal("legacy issuer encoding changed", err)
	}
}

func TestProviderRoleGrantSnapshotEncodingBindsDistinctEvidence(t *testing.T) {
	input := roleSnapshotInput()
	input.TimeEvidence = roleSnapshot(t, time.Unix(101, 0).UTC(), "selected-role-endpoint-v1", 7)
	set, err := organization.NewOAuth2ProviderRoleGrantSet(input)
	if err != nil {
		t.Fatal(err)
	}
	value, _ := set.Value()
	wire, err := json.Marshal(value.TimeEvidence)
	const want = `{"Kind":"oauth2-provider-role-snapshot","EndpointContractID":"selected-role-endpoint-v1","PolicyVersion":7,"SnapshotAt":"1970-01-01T00:01:41Z"}`
	if err != nil || string(wire) != want || !value.AssertedAt.IsZero() {
		t.Fatal("snapshot was encoded as issuer assertion evidence or lost its contract", err)
	}
	if _, err := json.Marshal(organization.OAuth2ProviderRoleSnapshot{}); err == nil {
		t.Fatal("invalid zero snapshot was serialized")
	}
}

func TestProviderRoleGrantSnapshotReplacementKeepsEvidenceDomain(t *testing.T) {
	base := roleSnapshotInput()
	base.TimeEvidence = roleSnapshot(t, time.Unix(101, 0).UTC(), "selected-role-endpoint-v1", 7)
	previous, err := organization.NewOAuth2ProviderRoleGrantSet(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		edit func(*organization.ProviderRoleGrantInput)
		want error
	}{
		{name: "same snapshot in newer flow"},
		{name: "new snapshot", edit: func(x *organization.ProviderRoleGrantInput) {
			x.TimeEvidence = roleSnapshot(t, time.Unix(102, 0).UTC(), "selected-role-endpoint-v1", 7)
		}},
		{name: "new policy", edit: func(x *organization.ProviderRoleGrantInput) {
			x.TimeEvidence = roleSnapshot(t, time.Unix(101, 0).UTC(), "selected-role-endpoint-v1", 8)
		}},
		{name: "same original flow", edit: func(x *organization.ProviderRoleGrantInput) { x.OriginalFlowStartedAt = base.OriginalFlowStartedAt }, want: organization.ErrConflict},
		{name: "older snapshot", edit: func(x *organization.ProviderRoleGrantInput) {
			x.TimeEvidence = roleSnapshot(t, time.Unix(100, 0).UTC(), "selected-role-endpoint-v1", 7)
		}, want: organization.ErrConflict},
		{name: "older policy", edit: func(x *organization.ProviderRoleGrantInput) {
			x.TimeEvidence = roleSnapshot(t, time.Unix(102, 0).UTC(), "selected-role-endpoint-v1", 6)
		}, want: organization.ErrConflict},
		{name: "other contract", edit: func(x *organization.ProviderRoleGrantInput) {
			x.TimeEvidence = roleSnapshot(t, time.Unix(102, 0).UTC(), "other-role-endpoint-v1", 7)
		}, want: organization.ErrConflict},
		{name: "member regression", edit: func(x *organization.ProviderRoleGrantInput) { x.MemberVersion-- }, want: organization.ErrConflict},
		{name: "mapping regression", edit: func(x *organization.ProviderRoleGrantInput) { x.MappingVersion-- }, want: organization.ErrConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := base
			input.OriginalFlowStartedAt = input.OriginalFlowStartedAt.Add(time.Microsecond)
			if test.edit != nil {
				test.edit(&input)
			}
			next, err := organization.NewOAuth2ProviderRoleGrantSet(input)
			if err != nil {
				t.Fatal(err)
			}
			if err := next.CheckReplacement(previous); !errors.Is(err, test.want) {
				t.Fatal("snapshot replacement ordering changed", err)
			}
		})
	}
	if err := previous.CheckReplacement(organization.OAuth2ProviderRoleGrantSet{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("missing snapshot predecessor was treated as ordered evidence", err)
	}
}

func TestOAuth2ProviderRoleGrantSetCannotReachLegacyNativeType(t *testing.T) {
	input := roleSnapshotInput()
	input.TimeEvidence = roleSnapshot(t, time.Unix(101, 0).UTC(), "selected-role-endpoint-v1", 7)
	selected, err := organization.NewOAuth2ProviderRoleGrantSet(input)
	if err != nil {
		t.Fatal(err)
	}
	selectedType, legacyType := reflect.TypeOf(selected), reflect.TypeFor[organization.ProviderRoleGrantSet]()
	if selectedType.AssignableTo(legacyType) || selectedType.ConvertibleTo(legacyType) {
		t.Fatal("snapshot set can reach issuer-only native writers through the legacy type")
	}
	projected, _ := selected.Value()
	legacy, err := organization.NewProviderRoleGrantSet(projected)
	if _, valid := legacy.Value(); !errors.Is(err, organization.ErrInvalidInput) || valid {
		t.Fatal("snapshot projection bypassed the issuer-only legacy constructor", err)
	}
	input.RoleIDs[0] = "changed-input"
	projected.RoleIDs[0] = "changed-output"
	if value, _ := selected.Value(); len(value.RoleIDs) != 1 || value.RoleIDs[0] != "reader" {
		t.Fatal("selected snapshot grant set retained mutable role IDs")
	}
}

func TestOAuth2ProviderRoleGrantSetPreservesCustomRoleAdmission(t *testing.T) {
	for _, test := range []struct {
		name  string
		roles []organization.ID
		valid bool
	}{
		{name: "explicit withdrawal", roles: []organization.ID{}, valid: true},
		{name: "no complete role set"},
		{name: "static owner", roles: []organization.ID{"owner"}},
		{name: "duplicate custom role", roles: []organization.ID{"reader", "reader"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := roleSnapshotInput()
			input.TimeEvidence = roleSnapshot(t, time.Unix(101, 0).UTC(), "selected-role-endpoint-v1", 7)
			input.RoleIDs = test.roles
			set, err := organization.NewOAuth2ProviderRoleGrantSet(input)
			value, valid := set.Value()
			if test.valid {
				if err != nil || !valid || value.RoleIDs == nil || len(value.RoleIDs) != 0 {
					t.Fatal("explicit snapshot withdrawal was not preserved", err)
				}
			} else if !errors.Is(err, organization.ErrInvalidInput) || valid {
				t.Fatal("snapshot profile weakened custom-role admission", err)
			}
		})
	}
}
