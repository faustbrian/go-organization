# Original organization deletion-plan custody

`NewDeletionPlanService` explicitly selects the public immutable deletion-plan
profile and the existing password owner's exact `identity.organization.delete`
primary proof. It borrows an existing `OperationService`, envelope keys, primary
pool, sessions and policy. Install the existing identity request-key and
request-key-preparation migrations; this profile adds no schema or journal.

`Retain` authenticates the current password-session owner of an archived
organization, the existing lifecycle read action, the distinct delete action
and the exact committed action-bound password proof. Its original preparation
callback performs bounded reads and encryption only. The existing coordinator
allocates the original command ID and acknowledges immutable request-key
ciphertext containing the exact tenant, organization, cascade/generation,
organization version, actual primary archive timestamp and consumer manifest.
It stores no raw bearer, initiating key or signed proof bytes. The fixed public
restore window and terminal-deletion tombstone policy remain thirty days each.
Capturing a plan before the restore window ends does not admit early deletion.

`ReadOriginal` is a genuinely read-only lookup: authorized absence allocates
nothing. It and matching `Retain` retries disclose only acknowledged original
metadata under current owner, session and read/delete/request-admission policy.
They never repeat original preparation or refresh any original proof/session
deadline. Changed initiating intent, plan generation, manifest or scope cannot
replace a retained mapping. Keep original envelope/fingerprint keys as required
by the existing custody owners. Cancellation and unknown mapping outcomes return
no custody; retry the same original key and intent, not a new identity.

`DeletionPlanCustody.Original` returns structural metadata and the original
binding, **not execution permission, a deletion receipt or consumer registration**.
The captured manifest must later be verified against actual installed consumers
and extensions by the eventual admission owner. Native Delete execution is admitted only through `Admit` (below); every
other Delete command is still rejected, and ordinary archive/restore paths
are unchanged except that restore refuses an organization with a pending
deletion.
No proof consumption, protected counter charge, delete journal, audit/outbox,
organization transition, consumer acknowledgement or deletion closure occurs.

## Organization hold authority

The native hold state and its version-fenced owner now exist (`OrganizationHoldMigrationSource`,
`NewOrganizationHoldService`). The requirements below remain the contract deletion admission must meet.

### Original requirement

The existing organization table and archive metadata have no organization legal
hold projection. Identity's `users.legal_hold` selects a user, not an organization;
audit's `RetentionEvent`/`RetentionStore` hold individual audit records. Neither
can be substituted for an organization's current lifecycle hold. Missing schema,
an absent audit hold or retained plan ciphertext must not mean “unheld.”

The finite next contract must supply an authoritative primary observation of
the exact tenant/organization, held state and positive monotonic hold version,
with an authorized exact set/release owner. Native deletion must lock that same
organization/hold authority in the original Work, check the selected current
owner, organization and hold versions, deny held/missing/unknown state and repeat
the hold fence before commit. A hold allows retained archived state, never
erasure. Release must not revive stale prepared authority. This is separate from
user privacy, audit-record retention and provider-specific cleanup contracts.

Only after that owner exists may the root `DeletionPreparer` receive a genuine
`DeletionPlanObservation` and the original native Work admit the exact saved
plan, consume its proof and publish an atomic protected pending transition.
Consumer completion, legal-hold-aware hard erasure and terminal tombstones are
subsequent lifecycle work, not claims made by this custody prerequisite.

## Bounded verification

Pure tests prove exact encrypted context and same-plan refusal, configuration
copying/serialization boundaries and complete manifest intent binding. The tagged
`TestDeletionPlanNativeOriginalCustodyAndReadOnlyDenial` witness uses the existing
native archive and genuine delete-action reauthentication producer, then checks
durable original retention, reconstructed retry/read, non-owner/wrong-action
refusal and unchanged ciphertext. It also checks that the proof, organization,
delete journal and domain effects remain untouched. This native witness requires
an explicitly approved isolated PostgreSQL fixture; compile is not runtime proof.

## Deletion admission

`Admit` takes the original `Retain` request (to locate the retained plan
custody), the plan digest, a fresh delete-action password proof, a reason and
a new idempotency key. It prepares with the root `DeletionPreparer` over a
reader that serves only the retained plan plus current primary state, then
executes one Work that locks the organization row, rechecks the archived
version, current owner and authority, the restoration window against
database time, the absence of a deletion cascade and the legal hold.
Unknown and Held holds are journaled as terminal refusals; Unheld must equal
the prepared record. The Work consumes the proof, advances the organization
version (the row stays archived) and inserts the `deletion_cascades` row with
status DeletionPending. Every hold change also advances the organization
version, so initialize the hold before retaining the plan.
