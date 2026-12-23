# Selected organization legal-hold authority

This is an internal selected schema of `identity.organization.update`, not a
new catalog operation, HTTP route, general administrative API or privacy
registry. The existing organization persistence owner remains authoritative.

Trusted composition must configure all of the following: the exact tenant,
authoritative human actor, immutable authority-profile ID, current existing
policy revision and an explicit borrowed `authorization.Service` for resource
`organization.legal-hold`. The actor is the configured privacy administrator,
a membership-free, tenant-bound privacy administrator: v1 names
a privacy-administrator authority for legal holds, never the organization's
owners, so owners can neither place, release nor block a hold. No ordinary
organization owner/update grant is consulted or substitutes for the
legal-hold resource decision. Rotating the configured actor stops the previous
administrator recovering its own earlier hold receipts, because recovery
requires the currently configured actor; this is fail-closed and intended. Missing authority policy is invalid. The legal-hold decision
binds the exact organization, transition, hold/organization versions and trusted
authority ID under the same existing policy-revision/epoch ownership contract.

`OrganizationHoldRecord` is structural current primary state. `Unknown` with
version zero represents uninitialized legacy state; it is not equivalent to
`Unheld`. Missing schema or subject returns an error, never an unheld default.
Explicit selected `InitializeHeld` or `InitializeUnheld` can establish version
one; `Place` requires known Unheld and `Release` requires known Held. No-op
place/release, stale/foreign records, overflow and inferred enrollment fail.
Every accepted transition advances both hold and organization versions. Thus
placing and releasing a hold cannot revive any old unheld record or immutable
deletion plan, even when the final boolean state again looks unheld.

`NewOrganizationHoldPreparer` borrows the existing Service and native hold read
port. `Get` discloses current hold state only to the same explicitly configured
authoritative actor under the legal-hold resource policy; the legal policy receives the explicit `read` purpose. Unknown may be
read for selected enrollment, never inferred unheld. `Prepare` authenticates,
reads current organization/hold state,
checks the legal-hold policy, reauthenticates and rechecks the exact observation
without mutating, consuming proofs or publishing effects. It returns a distinct
read-only intent with the original session validity bound; ordinary Execute
cannot consume it. This is not a permission token or hold-change receipt.

Native selected execution must authenticate its own original preparation,
retain the original request-key/coordinator ownership, lock the exact original
organization row, fence current authenticated actor and organization authority,
CAS the expected hold/organization versions, advance both epochs atomically
with protected audit/outbox and repeat the session/owner/hold checks before
the original Work commits. Generic feature metadata cannot substitute for the
configured legal-hold authority. Replays disclose the original outcome only
after current configured-actor/legal-resource authority checks; they never
prepare another transition or refresh the original deadline.

The forward native schema must preserve unknown existing rows instead of
backfilling “unheld.” It must be installed before selecting native code, leave
ordinary update/archive/restore framing unchanged and enforce monotonic
hold/organization changes. A held or unknown record permits retained archived
state, never deletion/erasure. The current unheld record must be locked and
matched again in the eventual original deletion Work; release never grants a
fresh deletion permission. Actual native hold changes and deletion admission
are separate consumers; this root contract makes neither completion claim.
