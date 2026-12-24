package organization

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// Delete selects organization deletion preparation, never archive or user
// deletion. The native owner must separately admit and execute the exact plan.
const Delete Operation = "identity.organization.delete"

// RetainDeletionPlan selects retention of the original deletion plan that Delete
// cites. It has its own request-key route, so one request key may serve a
// plan and its admission. It admits no deletion and executes no command.
const RetainDeletionPlan Operation = "identity.organization.deletion-plan"

func deletionOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "organization", OperationID: string(Delete), SchemaID: "organization-deletion", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// DeletionClose is the reconciler's terminal closure of an admitted deletion.
// It is a record-subject command of a deployment service account: no user is
// its subject and no session authorizes it. The operation ID is also the
// reconciler's exact authorization action on the organization resource.
const DeletionClose Operation = "organization.deletion.close"

func deletionClosureOperation() identity.FeatureOperation {
	return identity.OrganizationDeletionCloseOperation()
}

// DeletionClosedEvent is the single lifecycle event of every closure. The
// closure status (deleted or archived-held) is in the closure row and audit
// record; the kernel event itself carries only scalar version facts.
const DeletionClosedEvent = identity.OrganizationDeletionClosedEvent

func deletionPlanOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "organization", OperationID: string(RetainDeletionPlan), SchemaID: "organization-deletion-plan", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// DeletionRestoreWindow and DeletionTombstoneLifetime are the explicit v1
// reference profile. Tombstones start at actual terminal deletion, not planning.
const (
	DeletionRestoreWindow     = 30 * 24 * time.Hour
	DeletionTombstoneLifetime = 30 * 24 * time.Hour
)

// OrganizationDeletionConsumers returns the consumer catalog. A deployment's
// manifest names the organization owner and every installed catalog consumer;
// it is frozen per cascade at admission, so a consumer installed later never
// blocks an older cascade.
// A plan binds the manifest it was retained under: once the installed set
// changes, admitting that plan fails its digest check and the owner re-plans.
func OrganizationDeletionConsumers() []string {
	return []string{"organization", "identity/session", "identity/session/valkey", "identity/apikey", "identity/apikey/valkey", "identity/impersonation", "sso", "scim", "scim/organization", "oauth-server", "oauth-server/oidc", "identity/delivery", "authorization", "authorization/valkey", "audit"}
}

// OrganizationDeletionExternalConsumers returns the catalog consumers whose
// deletion includes an operation at an external provider, so an unsupported
// external delete may be waived (LIFECYCLE_CASCADES.md, "Cascade generation,
// acknowledgements, holds, and waivers"). It follows the cascade matrix: only
// the enterprise provider (sso: "a provider revocation/deletion result remains
// pending, rejected, unsupported, or outcome-unknown") and the SCIM connection
// (scim: "external/provider cleanup remains named pending, rejected,
// unsupported, or outcome-unknown") name an external operation. Every other
// consumer, scim/organization's local mapping included, is a required
// local-authority consumer and can never be waived.
func OrganizationDeletionExternalConsumers() []string {
	return []string{"scim", "sso"}
}

// DeletionConsumerContract captures an exact required consumer version, not an
// acknowledgement, registration, waiver or permission to omit another owner.
// External marks a consumer whose unsupported external delete the privacy
// administrator may waive; only OrganizationDeletionExternalConsumers may set
// it, and each of them must.
type DeletionConsumerContract struct {
	ID       string
	Version  uint64
	External bool
}

// NewDeletionConsumerContract returns the contract of a catalog consumer at
// version, external exactly when the catalog says so.
func NewDeletionConsumerContract(id string, version uint64) DeletionConsumerContract {
	return DeletionConsumerContract{ID: id, Version: version, External: slices.Contains(OrganizationDeletionExternalConsumers(), id)}
}

// DeletionPlanKey selects one original plan/cascade identity and generation for
// exactly one tenant and organization. ID allocation alone admits no cascade.
type DeletionPlanKey struct {
	TenantID       identity.TenantID
	OrganizationID ID
	CascadeID      CascadeID
	Generation     uint64
}

// Validate checks bounded scope only, not persistence or authority.
func (k DeletionPlanKey) Validate() error {
	if !safeID(string(k.TenantID)) || !safeID(string(k.OrganizationID)) || k.Generation == 0 {
		return ErrInvalidInput
	}
	_, err := ParseCascadeID(string(k.CascadeID))
	return err
}

// DeletionPlanDigest identifies immutable canonical plan metadata. It is not a
// credential, authenticated native record or proof that any cleanup occurred.
type DeletionPlanDigest [sha256.Size]byte

// DeletionPlanSpec is the native owner's structural original-plan projection.
// ArchivedAt is the original primary archive time. Consumers are copied and
// canonicalized; no child identity, credential, free-text reason or PII belongs
// in this metadata. Constructing it never persists or authorizes a plan.
// Archive time must be UTC/microsecond-exact and leave the full window within
// years 1..9999. Consumer IDs are 1..128 visible ASCII bytes, unique, with
// positive versions; at most 128 are accepted.
type DeletionPlanSpec struct {
	Key                                 DeletionPlanKey
	OrganizationVersion, ProfileVersion uint64
	ArchivedAt                          time.Time
	ConsumerManifestVersion             string
	Consumers                           []DeletionConsumerContract
}

// DeletionPlan is immutable structural metadata reconstructed by its native
// owner. Zero is invalid; Spec returns a detached copy. Reads may overlap.
type DeletionPlan struct{ state *deletionPlanState }
type deletionPlanState struct {
	spec   DeletionPlanSpec
	digest DeletionPlanDigest
}

// NewDeletionPlan validates and copies metadata without IO, ID allocation,
// registration, mutation, hold/closure inference or authority creation.
func NewDeletionPlan(s DeletionPlanSpec) (DeletionPlan, error) {
	consumers, err := deletionConsumers(s.Consumers)
	end := s.ArchivedAt.Add(DeletionRestoreWindow)
	validVersions := s.OrganizationVersion > 0 && s.OrganizationVersion < ^uint64(0) && s.ProfileVersion == 1
	validArchiveTime := !s.ArchivedAt.IsZero() && s.ArchivedAt.Location() == time.UTC && s.ArchivedAt == s.ArchivedAt.Truncate(time.Microsecond) && s.ArchivedAt.Year() >= 1 && end.Year() <= 9999
	if err != nil || s.Key.Validate() != nil || !validVersions || !validArchiveTime || !safeID(s.ConsumerManifestVersion) {
		return DeletionPlan{}, ErrInvalidInput
	}
	s.Consumers = consumers
	return DeletionPlan{state: &deletionPlanState{spec: s, digest: deletionDigest(s)}}, nil
}

// Spec returns owned metadata, not a native persistence or authorization proof.
func (p DeletionPlan) Spec() (DeletionPlanSpec, error) {
	if p.state == nil {
		return DeletionPlanSpec{}, ErrInvalidInput
	}
	s := p.state.spec
	s.Consumers = slices.Clone(s.Consumers)
	return s, nil
}

// Digest preserves the original canonical metadata identity; zero stays zero.
func (p DeletionPlan) Digest() DeletionPlanDigest {
	if p.state == nil {
		return DeletionPlanDigest{}
	}
	return p.state.digest
}

func deletionConsumers(in []DeletionConsumerContract) ([]DeletionConsumerContract, error) {
	if len(in) < 1 || len(in) > 128 {
		return nil, ErrInvalidInput
	}
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b DeletionConsumerContract) int { return strings.Compare(a.ID, b.ID) })
	for i, c := range out {
		if len(c.ID) < 1 || len(c.ID) > 128 || c.Version == 0 || i > 0 && out[i-1].ID == c.ID || c.External != slices.Contains(OrganizationDeletionExternalConsumers(), c.ID) {
			return nil, ErrInvalidInput
		}
		for _, b := range []byte(c.ID) {
			if b < 33 || b > 126 {
				return nil, ErrInvalidInput
			}
		}
	}
	return out, nil
}

func deletionDigest(s DeletionPlanSpec) DeletionPlanDigest {
	h := sha256.New()
	number := func(v uint64) { var b [8]byte; binary.BigEndian.PutUint64(b[:], v); _, _ = h.Write(b[:]) }
	text := func(v string) { number(uint64(len(v))); _, _ = h.Write([]byte(v)) }
	text("organization-deletion-plan-v1")
	text(string(s.Key.TenantID))
	text(string(s.Key.OrganizationID))
	text(string(s.Key.CascadeID))
	number(s.Key.Generation)
	number(s.OrganizationVersion)
	number(s.ProfileVersion)
	text(s.ArchivedAt.Format(time.RFC3339Nano))
	number(uint64(DeletionRestoreWindow))
	number(uint64(DeletionTombstoneLifetime))
	text(s.ConsumerManifestVersion)
	number(uint64(len(s.Consumers)))
	for _, c := range s.Consumers {
		text(c.ID)
		number(c.Version)
		external := uint64(0)
		if c.External {
			external = 1
		}
		number(external)
	}
	var out DeletionPlanDigest
	copy(out[:], h.Sum(nil))
	return out
}

// Format withholds correlated tenant/organization/plan metadata.
func (DeletionPlan) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.DeletionPlan(redacted)"))
}

// MarshalJSON prevents accidental implicit metadata export.
func (DeletionPlan) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
