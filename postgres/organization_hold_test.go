package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func TestOrganizationHoldNativeRequiresSelectedOwner(t *testing.T) {
	if _, err := NewOrganizationHoldService(nil, organization.OrganizationHoldConfig{}); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("missing selected owner accepted", err)
	}
	for _, source := range []*OrganizationHoldService{nil, {}} {
		if got, err := source.Get(t.Context(), organization.OrganizationHoldReadRequest{}); !errors.Is(err, organization.ErrInvalidInput) || got != (organization.OrganizationHoldObservation{}) {
			t.Fatal("ordinary source disclosed protected hold state", err)
		}
		if got, err := source.Change(t.Context(), OrganizationHoldOperationRequest{}, "127.0.0.1"); !errors.Is(err, organization.ErrInvalidInput) || got != (organization.StoreResult{}) {
			t.Fatal("missing source changed hold authority", err)
		}
	}
	for _, op := range new(Contributor).FeatureOperations() {
		if op == organization.OrganizationHoldOperation() {
			t.Fatal("ordinary contributor selected hold authority")
		}
	}
}

// Synthetic scalar framing tests only the private opaque-command guard. It
// provides no session/Work and is not native execution or policy evidence.
func TestOrganizationHoldOriginalOpaqueCommandCannotBeReconstructed(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	profile := organization.OrganizationHoldProfile{Version: 1, TenantID: "tenant", ActorID: "actor", AuthorityID: "legal-authority", PolicyVersion: 1}
	binding := identity.CommandBinding{CommandID: id, TenantID: profile.TenantID, UserID: profile.ActorID, ActorID: identity.ActorID(profile.ActorID), ActorKind: authorization.SubjectUser, RecordID: "org", OperationID: string(organization.Update), SchemaID: organization.OrganizationHoldOperation().SchemaID, SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "original"}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: organization.OrganizationHoldOperation()}
	original, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	reconstructed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	before := organization.OrganizationHoldRecord{TenantID: "tenant", OrganizationID: "org", OrganizationVersion: 7, State: organization.OrganizationHoldUnknown}
	after, err := before.Next(organization.OrganizationHoldInitializeUnheld)
	if err != nil {
		t.Fatal(err)
	}
	in := organization.OrganizationHoldInput{Binding: binding, Profile: profile, Before: before, After: after, Change: organization.OrganizationHoldInitializeUnheld, Organization: organization.Organization{ID: "org", TenantID: "tenant", Version: 7}, Actor: organization.Member{Role: organization.RoleOwner, Active: true}}
	owner := &Contributor{repository: new(Repository), config: ContributorConfig{PolicyID: "policy", PolicyVersion: 1}, organizationHold: &organizationHoldInvocation{owner: &OrganizationHoldService{config: organization.OrganizationHoldConfig{Profile: profile}}, input: &in, command: original}}
	if _, err := owner.decode(original); err != nil {
		t.Fatal("private original frame rejected", err)
	}
	if _, err := owner.decode(reconstructed); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("naked reconstructed metadata replaced authorized original intent", err)
	}
	owner.organizationHold.input = nil
	if _, err := owner.decode(original); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("query-only replay clone gained execution", err)
	}
}

func TestOrganizationHoldForwardSchemaRetainsUnknownAndMonotonicAuthority(t *testing.T) {
	source := OrganizationHoldMigrationSource{AddVersion: 330, ValidateVersion: 331}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("selected forward hold schema unavailable", err)
	}
	add, validate := history[0].UpSQL(), history[1].UpSQL()
	for _, marker := range []string{"ADD COLUMN deletion_legal_hold boolean", "ADD COLUMN deletion_legal_hold_version numeric", "IS NULL", "IS NOT NULL", "OLD.version+1", "OLD.deletion_legal_hold_version+1", "BEFORE INSERT OR UPDATE OR DELETE", "BEFORE TRUNCATE", "SET LOCAL lock_timeout='2s'"} {
		if !strings.Contains(add, marker) {
			t.Fatal("missing authoritative unknown/epoch guard", marker)
		}
	}
	if strings.Contains(add, "DEFAULT false") || strings.Contains(add, "UPDATE organization.organizations SET") || !strings.Contains(validate, "VALIDATE CONSTRAINT") {
		t.Fatal("legacy unknown was inferred unheld or validation folded into add")
	}
	for _, invalid := range []OrganizationHoldMigrationSource{{}, {AddVersion: 1}, {AddVersion: 2, ValidateVersion: 1}} {
		if _, err := invalid.Load(t.Context()); !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatal("invalid forward versions accepted", err)
		}
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(stopped); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled migration source proceeded", err)
	}
}
