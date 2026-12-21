# Native selected team fields

This opt-in profile persists the root's closed ordinary team string/bool/int64
fields. The comparable `Team` and `Organization`, raw APIs, original-key custody,
current manager/session policy, and sole native transaction owner are unchanged.
It does not add fields to organizations, members, invitations or roles.

## Composition and rollout

1. Apply `TeamMigrationSource` and `TeamLifecycleMigrationSource`, then allocate
   an unused later version for `TeamFieldsMigrationSource`. Apply this empty
   expansion through the existing migration runner **before** selecting fields.
   The new tables have primary/FK/ordinal constraints and local two-second lock
   and five-second statement timeouts. No installed table/checksum is altered
   and no data is backfilled. The new foreign-key validation scans empty tables;
   referenced team-table lock acquisition is bounded by the local timeout.
2. Set `ContributorConfig.TeamFields` to the exact root `TeamFieldsConfig`,
   alongside the existing team configuration with `LifecycleVersion: 1`.
   Supply the declared schema, normalization, validation, redaction and registered
   reasons. Rebuild the existing contributor registry/coordinator/service with
   this immutable selection; policy ID/revision and canonical IDs stay core-owned.
3. Use `OperationService.CreateTeamFields` and `UpdateTeamFields` with the original
   key, exact organization/team epochs and typed scalar intent.
   `GetTeamFields` is a separate current manager-authorized field projection,
   not a reconstructed mutation result. The ordinary `StoreResult` stays exact
   across retries and `RecoverOperation`.

The explicit native preparation equivalents are `Service.PrepareCreateTeamFields`
and `PrepareUpdateTeamFields`, followed by the same `Execute` and `Recovery`.
The [root profile](../docs/team-fields.md) owns declarations and policy semantics.
The [genuine original-key walkthrough](team_fields_integration_test.go) exercises
the native APIs with synthetic identities, current credentials, default zero and
false, field-only update, omitted-value retention, replay, recovery and denials.

The participant registers raw descriptors and the distinct
`organization-team-fields` create/update schema. Unconfigured/older owners reject
selected framing rather than drop field intent. Schema ID/version/fingerprint
and named scalar values enter the existing command and original-key intent;
there is no arbitrary JSON payload. Raw paths remain independent of these tables.

The original aggregate and team locks fence field merges and actual change.
A true selected no-op and the historical same-name raw update still conflict.
Team and organization successors, fields, journal, protected audit and lifecycle
effects commit on the same Work. A failed mandatory lifecycle effect rolls back
the metadata too. Existing audit/outbox records do not copy field contents.

The exact tenant/organization/team lookup returns at most 16 scalars and fences
the current primary organization/actor/team on both sides. The root then applies
canonical team-read authorization, schema-read authorization, declared output
permissions, redaction and final current-read fences. A schema allow cannot
replace canonical team-read permission. Missing stored profiles remain absent;
reads do not invent defaults. A different stored nonzero profile conflicts.

The existing team-delete owner removes the live team row and retains its normal
identity tombstone. The profile foreign key follows that live row with
`ON DELETE CASCADE`, removing one profile and at most 16 scalar rows in the same
Work. This preserves existing team deletion and avoids retaining new metadata;
it adds no organization-delete authority or external cascade engine.

If installation fails, roll forward before enabling typed methods. Disabling
selection or reverting callers leaves additive tables and raw behavior intact.
Retain the matching schema/registrations while selected historical recovery is
supported. No destructive Down or automatic schema rewrite is provided.

## Bounded query proof

`TestNativeTeamFieldsMaximumAndBoundedQueryPlans` exercises real original-key
maximum-16 create and field-only update, then captures the actual reader SQL and
arguments in an analyzed isolated PostgreSQL 18.7 fixture: 1000 teams in the hot
organization, 999 profiles and 15,969 scalar rows. Sparse and absent profiles have
their own genuine live team rows. These controlled rows do not establish bulk
writer admission, production throughput or larger-deployment performance.

The actual reader uses string/string/string bindings. Its primary-key profile
lookup returns one row; its tenant/organization/team/ordinal index returns 16 or
one scalar row, with zero filtered rows. Absent profiles avoid the scalar scan.
Three warm samples per partition measured the complete repository read
(including two existing primary metadata fences, seven pgx calls): 1.786–5.712ms
for maximum-16, 2.714–4.893ms for sparse, and 2.734–5.981ms for no profile.
The added SELECT execution measured 0.033–0.042ms, 0.026–0.033ms and 0.016–0.021ms
respectively. This is the repository owner read, not the full root policy/session
projection or an HTTPS latency measurement.

The actual INSERT/UPSERT statements and closed scalar argument builder are
measured in rolled-back transactions for existing/new profile/value rows and
string/bool/int64 arms. They use Work's primitive binary OID profile: text 25
identifiers converted to installed directory domains, int2 ordinal, int8
schema version/integer, bool, bytea, and null inactive arms. Point statement
execution measured 0.040–0.189ms. Max16 original-key admission plus commit measured
about 380ms for create and 370ms for update. Plans, actual installed columns/indexes,
typed arguments, rows/loops and buffers are emitted by the focused test.

These are local warm-cache samples without concurrent service load, not a
production-scale or performance-improvement claim.
