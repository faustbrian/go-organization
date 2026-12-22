package postgres

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func reconcileWithdrawalInput(t *testing.T) (DirectoryMembershipInput, ManagedSCIMReconcileWithdrawalCustody) {
	t.Helper()
	now := time.Now().UTC()
	source := DirectoryMembershipSource{TenantID: "tenant", OrganizationID: "organization", UserID: "target", ProviderID: "provider", ConnectionID: "connection", ResourceID: "resource"}
	observation := organization.CredentialAuthorityObservation{TenantID: source.TenantID, OrganizationID: source.OrganizationID, Version: 13, CredentialVersion: 2, ReadStartedAt: now, VerifiedAt: now, ValidUntil: now.Add(20 * time.Second)}
	input := DirectoryMembershipInput{Source: source, ActorID: "administrator", Organization: observation, MemberVersion: 4, MemberAuthorizationVersion: 5, ExpectedVersion: 7, Action: DirectoryMembershipWithdraw}
	administrator := observation
	administrator.Actor = organization.Member{TenantID: source.TenantID, OrganizationID: source.OrganizationID, UserID: "administrator", Role: organization.RoleAdministrator, Active: true, Version: 8, AuthorizationVersion: 9}
	custody := ManagedSCIMReconcileWithdrawalCustody{
		ParentCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", ChildCommandID: "AgICAgICAgICAgICAgICAg",
		ParentFingerprint: [32]byte{1}, SourceAuthority: [32]byte{2}, MappingDigest: [32]byte{3}, ProjectionDigest: [32]byte{4},
		ConnectionVersion: 11, ResourceGeneration: 6, ProjectionCommandID: "AwMDAwMDAwMDAwMDAwMDAw", Inactive: true, Administrator: administrator,
	}
	return input, custody
}

func reconcileWithdrawalCommand(t *testing.T, input DirectoryMembershipInput, custody ManagedSCIMReconcileWithdrawalCustody, update DirectoryMembershipUpdate) identity.FeatureCommandSpec {
	t.Helper()
	op := managedSCIMReconcileWithdrawalRegistration().Operation
	field, err := update.Field()
	if err != nil {
		t.Fatal(err)
	}
	return identity.FeatureCommandSpec{Operation: op, Binding: identity.CommandBinding{CommandID: custody.ChildCommandID, TenantID: input.Source.TenantID, UserID: input.Source.UserID, ActorID: input.ActorID, ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "scim", PolicyVersion: 1, CorrelationID: string(custody.ParentCommandID), RecordID: string(input.Source.ResourceID)}, Fields: []identity.FeatureField{field}}
}

func TestManagedSCIMReconcileWithdrawalAcceptsMembershipOnlyOriginal(t *testing.T) {
	for _, deleted := range []bool{false, true} {
		input, custody := reconcileWithdrawalInput(t)
		if deleted {
			custody.Inactive = false
			custody.Deleted = true
		}
		update, err := NewManagedSCIMReconcileMembershipWithdrawal(input, custody)
		if err != nil || update.RecordID() != string(input.Source.ResourceID) || update.BeforeVersion() != 7 || update.AfterVersion() != 8 {
			t.Fatal("exact active source withdrawal rejected or projection used as contribution version", err)
		}
		spec := reconcileWithdrawalCommand(t, input, custody, update)
		if err := requireManagedSCIMReconcileWithdrawalScope(spec.Binding, managedSCIMReconcileWithdrawalRegistration(), kernel.LifecyclePlan{}, spec, update); err != nil {
			t.Fatal("exact human original child rejected", err)
		}
	}
}

func TestManagedSCIMReconcileWithdrawalRejectsMissingAuthorityAndUnselectedSources(t *testing.T) {
	for _, scenario := range []string{"no-contribution", "grant", "identity-update", "no-parent", "same-child", "no-fingerprint", "no-source-authority", "no-mapping", "no-connection-version", "no-generation", "active", "ambiguous-tombstone", "owner-only", "ordinary-member", "foreign-administrator", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			input, custody := reconcileWithdrawalInput(t)
			switch scenario {
			case "no-contribution":
				input.ExpectedVersion = 0
			case "grant":
				input.Action = DirectoryMembershipGrant
			case "identity-update":
				input.User = identity.User{ID: input.Source.UserID}
			case "no-parent":
				custody.ParentCommandID = ""
			case "same-child":
				custody.ChildCommandID = custody.ParentCommandID
			case "no-fingerprint":
				custody.ParentFingerprint = [32]byte{}
			case "no-source-authority":
				custody.SourceAuthority = [32]byte{}
			case "no-mapping":
				custody.MappingDigest = [32]byte{}
			case "no-connection-version":
				custody.ConnectionVersion = 0
			case "no-generation":
				custody.ResourceGeneration = 0
			case "active":
				custody.Inactive = false
			case "ambiguous-tombstone":
				custody.Deleted = true
			case "owner-only":
				custody.Administrator.Actor = organization.Member{}
			case "ordinary-member":
				custody.Administrator.Actor.Role = organization.RoleMember
			case "foreign-administrator":
				custody.Administrator.Actor.UserID = "other"
			case "expired":
				custody.Administrator.ValidUntil = time.Now().Add(-time.Second)
			}
			if update, err := NewManagedSCIMReconcileMembershipWithdrawal(input, custody); !errors.Is(err, organization.ErrInvalidInput) || update != (DirectoryMembershipUpdate{}) {
				t.Fatal("unselected source or missing original authority accepted", err)
			}
		})
	}
}

func TestManagedSCIMReconcileWithdrawalBindsOriginalTuple(t *testing.T) {
	input, custody := reconcileWithdrawalInput(t)
	update, err := NewManagedSCIMReconcileMembershipWithdrawal(input, custody)
	if err != nil {
		t.Fatal(err)
	}
	field, _ := update.Field()
	original := reconcileWithdrawalCommand(t, input, custody, update)
	for _, scenario := range []string{"parent", "child", "generation", "connection", "mapping", "member", "contribution", "resource", "provider", "user"} {
		t.Run(scenario, func(t *testing.T) {
			i, c := input, custody
			switch scenario {
			case "parent":
				c.ParentCommandID = "BAQEBAQEBAQEBAQEBAQEBA"
			case "child":
				c.ChildCommandID = "BAQEBAQEBAQEBAQEBAQEBA"
			case "generation":
				c.ResourceGeneration++
			case "connection":
				c.ConnectionVersion++
			case "mapping":
				c.MappingDigest[0]++
			case "member":
				i.MemberVersion++
			case "contribution":
				i.ExpectedVersion++
			case "resource":
				i.Source.ResourceID = "other-resource"
			case "provider":
				i.Source.ProviderID = "other-provider"
			case "user":
				i.Source.UserID = "other-user"
			}
			changed, err := NewManagedSCIMReconcileMembershipWithdrawal(i, c)
			if err != nil {
				t.Fatal(err)
			}
			other, _ := changed.Field()
			if bytes.Equal(field.Value.Bytes, other.Value.Bytes) {
				t.Fatal("changed tuple reused original contribution commitment")
			}
			if err := requireManagedSCIMReconcileWithdrawalScope(original.Binding, managedSCIMReconcileWithdrawalRegistration(), kernel.LifecyclePlan{}, original, changed); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("original child adopted a newly prepared source tuple", err)
			}
		})
	}
}

func TestManagedSCIMReconcileWithdrawalRejectsUnownedWork(t *testing.T) {
	input, custody := reconcileWithdrawalInput(t)
	update, err := NewManagedSCIMReconcileMembershipWithdrawal(input, custody)
	if err != nil {
		t.Fatal(err)
	}
	repository := &Repository{}
	if _, err := repository.LockDirectoryMembershipUpdate(t.Context(), kernel.Work{}, nil, identity.Command{}, update); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("unowned Work acquired membership custody", err)
	}
	if _, err := repository.ApplyDirectoryMembershipUpdate(t.Context(), kernel.Work{}, nil, identity.Command{}, update, DirectoryMembershipLock{}); !errors.Is(err, identity.ForbiddenError{}) {
		t.Fatal("unowned Work withdrew a source", err)
	}
	if status, _, err := repository.RecoverSCIMManagedReconcileWithdrawalEffect(t.Context(), kernel.RecoveryWork{}, nil, identity.Command{}, update); !errors.Is(err, identity.ForbiddenError{}) || status != kernel.RecoveryUnknown {
		t.Fatal("unowned recovery fabricated child commitment", status, err)
	}
}

func TestManagedSCIMReconcileWithdrawalRejectsForeignChildAndProjectionLifecycle(t *testing.T) {
	for _, scenario := range []string{"parent", "child", "actor", "service-account", "target", "operation", "schema", "projection-lifecycle", "field", "missing-field"} {
		t.Run(scenario, func(t *testing.T) {
			input, custody := reconcileWithdrawalInput(t)
			update, err := NewManagedSCIMReconcileMembershipWithdrawal(input, custody)
			if err != nil {
				t.Fatal(err)
			}
			spec := reconcileWithdrawalCommand(t, input, custody, update)
			lifecycle := kernel.LifecyclePlan{}
			switch scenario {
			case "parent":
				spec.Binding.CorrelationID = "other-parent"
			case "child":
				spec.Binding.CommandID = "BAQEBAQEBAQEBAQEBAQEBA"
			case "actor":
				spec.Binding.ActorID = "other-administrator"
			case "service-account":
				spec.Binding.ActorKind = authorization.SubjectServiceAccount
			case "target":
				spec.Binding.UserID = "other-user"
			case "operation":
				spec.Operation.OperationID = "identity.scim.user-delete"
			case "schema":
				spec.Operation.SchemaID = "identity.scim.user-delete.managed-v1"
			case "projection-lifecycle":
				lifecycle = kernel.LifecyclePlan{EventType: "scim.user_deleted.v1", BeforeVersion: 6, AfterVersion: 7}
			case "field":
				spec.Fields[0].Value.Bytes = []byte("substituted")
			case "missing-field":
				spec.Fields = nil
			}
			if err := requireManagedSCIMReconcileWithdrawalScope(spec.Binding, managedSCIMReconcileWithdrawalRegistration(), lifecycle, spec, update); !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("foreign original or projection-changing profile accepted", err)
			}
		})
	}
}

// A trailing application clock stamps both observations slightly in the past;
// the system-clock preflight still accepts them.
func TestManagedSCIMReconcileWithdrawalAcceptsTrailingApplicationClock(t *testing.T) {
	input, custody := reconcileWithdrawalInput(t)
	lag := -100 * time.Millisecond
	for _, o := range []*organization.CredentialAuthorityObservation{&input.Organization, &custody.Administrator} {
		o.ReadStartedAt, o.VerifiedAt, o.ValidUntil = o.ReadStartedAt.Add(lag), o.VerifiedAt.Add(lag), o.ValidUntil.Add(lag)
	}
	if _, err := NewManagedSCIMReconcileMembershipWithdrawal(input, custody); err != nil {
		t.Fatal("reconcile withdrawal refused trailing observation", err)
	}
}
