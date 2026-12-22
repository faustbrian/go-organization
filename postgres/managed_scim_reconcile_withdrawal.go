package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ManagedSCIMReconcileWithdrawalCustody freezes one original reconciliation
// child. Digests bind the native owner's authenticated parent, source authority,
// mappings and exact projection, not permission to manufacture those facts.
// The SCIM owner must retain its session/directory/connection fences and prove
// explicit inactivity or an exact tombstone in this same Work. This profile
// only withdraws membership under RemoveMembership; it cannot change identity
// or projection state. Zero is invalid; construction performs no IO.
type ManagedSCIMReconcileWithdrawalCustody struct {
	ParentCommandID, ChildCommandID, ProjectionCommandID                identity.CommandID
	ParentFingerprint, SourceAuthority, MappingDigest, ProjectionDigest [32]byte
	ConnectionVersion, ResourceGeneration                               uint64
	Deleted, Inactive                                                   bool
	Administrator                                                       organization.CredentialAuthorityObservation
}

func (ManagedSCIMReconcileWithdrawalCustody) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.ManagedSCIMReconcileWithdrawalCustody(redacted)"))
}

type managedSCIMReconcileWithdrawal struct {
	custody ManagedSCIMReconcileWithdrawalCustody
}

func managedSCIMReconcileWithdrawalRegistration() kernel.FeatureRegistration {
	return kernel.SCIMManagedReconcileWithdrawalRegistration()
}

// NewManagedSCIMReconcileMembershipWithdrawal freezes exactly one active,
// current-incarnation source contribution. Input.Organization is the original
// owner-only observation; custody.Administrator retains the actual human's
// original organization/member observation. The source owner must bind Field
// into the original child before reservation and enlist the normal native
// lock/apply/final effect checks. Unlike DELETE/PATCH/Replace, this profile
// forbids a projection lifecycle; its receipt advances only the contribution.
// Its preflight freshness checks on Organization and Administrator use the
// system clock; the repository's apply-time checks use its configured clock
// and database time.
func NewManagedSCIMReconcileMembershipWithdrawal(i DirectoryMembershipInput, c ManagedSCIMReconcileWithdrawalCustody) (DirectoryMembershipUpdate, error) {
	bad := func() (DirectoryMembershipUpdate, error) {
		return DirectoryMembershipUpdate{}, organization.ErrInvalidInput
	}
	if !i.Source.validate() || !scope(string(i.ActorID)) || i.Action != DirectoryMembershipWithdraw || i.User != (identity.User{}) ||
		i.MemberVersion == 0 || i.MemberAuthorizationVersion == 0 || i.ExpectedVersion == 0 || i.ExpectedVersion == math.MaxUint64 ||
		i.Organization.Validate(i.Source.organizationQuery(), time.Now().UTC()) != nil || c.ConnectionVersion == 0 || c.ResourceGeneration == 0 || c.ResourceGeneration > math.MaxInt64 ||
		c.ParentFingerprint == ([32]byte{}) || c.SourceAuthority == ([32]byte{}) || c.MappingDigest == ([32]byte{}) || c.ProjectionDigest == ([32]byte{}) || c.Deleted == c.Inactive {
		return bad()
	}
	for _, command := range []identity.CommandID{c.ParentCommandID, c.ChildCommandID, c.ProjectionCommandID} {
		if _, err := identity.ParseCommandID(string(command)); err != nil {
			return bad()
		}
	}
	if c.ParentCommandID == c.ChildCommandID {
		return bad()
	}
	a := c.Administrator
	q := organization.CredentialAuthorityQuery{TenantID: i.Source.TenantID, OrganizationID: i.Source.OrganizationID, ActorID: identity.UserID(i.ActorID)}
	if a.Validate(q, time.Now().UTC()) != nil || (a.Actor.Role != organization.RoleOwner && a.Actor.Role != organization.RoleAdministrator) ||
		a.Version != i.Organization.Version || a.CredentialVersion != i.Organization.CredentialVersion ||
		a.ReadStartedAt != i.Organization.ReadStartedAt || a.VerifiedAt != i.Organization.VerifiedAt || a.ValidUntil != i.Organization.ValidUntil {
		return bad()
	}
	wire, err := json.Marshal(struct {
		Input   DirectoryMembershipInput
		Custody ManagedSCIMReconcileWithdrawalCustody
	}{i, c})
	if err != nil {
		return bad()
	}
	return DirectoryMembershipUpdate{state: &directoryMembershipUpdateState{
		input: i, recordID: string(i.Source.ResourceID), digest: directoryMembershipDigest("organization.directory-membership.managed-scim-reconcile-withdrawal.v1", wire),
		reconcile: &managedSCIMReconcileWithdrawal{custody: c},
	}}, nil
}

func requireManagedSCIMReconcileWithdrawalScope(b identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, spec identity.FeatureCommandSpec, update DirectoryMembershipUpdate) error {
	if update.state == nil || update.state.reconcile == nil {
		return identity.ForbiddenError{}
	}
	i, c := update.state.input, update.state.reconcile.custody
	expected := managedSCIMReconcileWithdrawalRegistration()
	if registration != expected || lifecycle != (kernel.LifecyclePlan{}) || spec.Binding != b || spec.Operation != expected.Operation || b.ValidateFor(expected.Operation) != nil ||
		b.CommandID != c.ChildCommandID || b.CorrelationID != string(c.ParentCommandID) || b.TenantID != i.Source.TenantID || b.UserID != i.Source.UserID ||
		b.ActorKind != authorization.SubjectUser || b.ActorID != i.ActorID || b.RecordID != string(i.Source.ResourceID) {
		return identity.ForbiddenError{}
	}
	matches := 0
	for _, field := range spec.Fields {
		if field.Name != directoryMembershipField {
			continue
		}
		if field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, update.state.digest[:]) {
			return identity.ForbiddenError{}
		}
		matches++
	}
	if matches != 1 {
		return identity.ForbiddenError{}
	}
	return nil
}

// Called only after the canonical organization writer lock is held. The same
// original administrator row and scoped authorization epoch remain mandatory
// even when this child advances the organization by removing its last source.
func (r *Repository) requireSCIMReconcileWithdrawalAdministrator(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, update DirectoryMembershipUpdate, organizationVersion uint64) error {
	if update.state.reconcile == nil {
		return nil
	}
	a := update.state.reconcile.custody.Administrator
	a.Version = organizationVersion
	return r.RequireCredentialAuthority(ctx, w, owner, a)
}

func (u DirectoryMembershipUpdate) managedWithdrawal() bool {
	return u.state != nil && (u.state.managedSCIM != nil || u.state.reconcile != nil)
}

func (u DirectoryMembershipUpdate) managedWithdrawalActive() bool {
	return u.state.reconcile != nil || u.state.managedSCIM != nil && u.state.managedSCIM.contributionActive
}
