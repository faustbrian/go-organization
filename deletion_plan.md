# Original organization deletion-plan preparation

This explicitly selected root profile performs read-only preparation for
`identity.organization.delete` with the distinct `organization-deletion`
descriptor. It does not alias archive, restore, team deletion or user deletion.
It neither creates a durable plan nor admits, executes or closes a cascade.

## Native original plan and reference profile

The eventual original organization persistence owner implements
`DeletionPlanReader.ReadDeletionPlan`. It must read the exact pre-existing
tenant/organization/cascade ID and generation with current primary organization,
owner, hold and cascade observations. It must not create or infer a plan from
caller-supplied digest/IDs, a provider claim or a retained receipt. Missing and
foreign scope must remain redacted. This root contract adds no alternate store,
journal, background worker, transaction or SQL callback.

`NewDeletionPlan` reconstructs bounded structural metadata. Its canonical digest
binds tenant, organization, original cascade ID/generation, archived organization
version/time, profile version, consumer manifest and every consumer ID/version.
Equivalent consumer ordering is canonical; caller slices and returned metadata
cannot change the frozen plan. Construction, a digest and ID allocation grant
no native persistence, registration or deletion authority.

Version 1 explicitly selects the reference thirty-day archive restoration window
and thirty-day domain/slug tombstone lifetime. Preparation becomes eligible at
the original archive time plus thirty days. Tombstones begin only at actual
terminal deletion; preparation cannot start their reuse clock. This is a fixed
selected reference profile, not a change to existing archive/restore defaults.

`OrganizationDeletionConsumers` identifies the mandatory catalog owners. The
trusted preparation configuration must include them, exact positive contract
versions, a versioned manifest and every installed extension. The native owner
must additionally verify actual registered contracts and capture the complete
set durably. A configuration list is not registration or an acknowledgement.

## Read-only preparation

Construct `NewDeletionPreparer` with the existing `Service`, original native
reader and explicit version/audience/manifest configuration. `Prepare` requires
the exact original plan key/digest, expected archived organization version,
stable command ID, bounded reason and original typed password reauthentication
projection for the exact deletion action.

The existing session and authorization owners still decide current access. The
reader's current owner must match the authenticated actor and organization; an
administrator role name alone is insufficient. Policy must expressly allow the
delete action for that organization/current policy epoch. The root validates
the typed proof's scope/freshness but cannot authenticate its signed original
record or consume it: those remain the existing native password owner's duty.

After policy, preparation reauthenticates and reads the same original plan and
owner again. Changed digest, generation, manifest, organization/member epoch,
expired proof or original observation deadline denies without mutation. The
result retains the earliest original session/proof deadline and never renews it.

`DeletionPreparation` is immutable borrowed intent, not an executable `Command`,
receipt, new validity lease or authority. Existing `Execute` cannot consume it.
Native execution must bind every input into its original command and recheck
current owner/last-owner policy, exact plan, holds, factor/risk authority and
authentic one-use action proof in the one original transaction.

## Holds, pending work and closure

The plan observation carries the organization's current legal-hold record.
Only Unheld admits deletion. Preparation carries the record into its input;
the native owner reads the hold again under the organization row lock and
journals the refusal as an audited terminal outcome: Held denies with
`ErrForbidden`, and Unknown, the state of every organization the hold
migration found and of every organization created since, refuses with the
typed `ErrHoldUninitialized`.
The operator step is `OrganizationHoldService.Change` with
`OrganizationHoldInitializeUnheld`, performed by the configured privacy
administrator; deletion can then be retried.

An already admitted pending, held, closed or unknown cascade requires original
recovery; none permits a replacement preparation or implies cleanup succeeded.
Current legal holds deny this hard-deletion preparation. Existing archival
authority denial remains intact: refusing hard deletion does not restore access
or prevent the separately owned revocation/maximum lawful cleanup obligations.

The eventual native owner must admit deletion-pending separately, retain its
captured consumers and hold state, and use generation-bound acknowledgements.
Only its later closure transaction may establish deleted, archived-held or
completed-local-with-external-limitation under the existing catalog rules.
External outage/unknown outcomes are not unsupported-delete waivers. This root
profile makes no physical deletion, acknowledgement or terminal status claim.

## Evidence boundary

Root tests use the existing core session/policy fixture and a deliberate
original-plan read supplier. They prove bounded read-only preparation,
held/foreign/pending/closed and same-plan mismatch refusal, reference-window and
proof-deadline behavior, immutable consumer metadata and unchanged archive/
restore operation contracts. They do not prove native plan persistence,
password signature/consumption, SQL locking, cleanup or full lifecycle closure.
