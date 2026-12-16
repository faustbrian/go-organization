# Native privacy-export visibility prerequisite

Input: exact organization `bfeef3e9c6322e03e71a773fa5b3ec9f4bd3e6ac`.
Ownership: new `postgres/privacy_export_visibility*` files only. No commit,
stage, branch, push, history modification or production operation in this lane.

## Contract and decision

The exported data remains the native organization and retained membership
tables. A separate positive visibility field on the **existing** tenant lock
row represents their committed portable projection. It is not organization
authority, the aggregate version, a subject lifecycle position or history.

The consuming read selects the current native partition and its matching
visibility in one statement. A later statement must reject a different
visibility; it cannot label current data as the earlier cut. No read acquires
a lock, advances visibility or opens another transaction.

Two designs considered once: (1) per-subject counters, requiring organization
metadata writes to enumerate every retained member; (2) a conservative tenant
counter using native tenant serialization. The latter avoids fan-out, a new
membership database and a new synchronization owner. An unrelated change in
the same tenant may invalidate a cut, which is an intentional safe ceiling.

The caller installs the optional migration before using the reader. Installation
reserves and stores a positive baseline for that installed native state;
pre-install history is not exported as earlier history. Existing rows without
their canonical tenant serialization row are unqualified, so installation
must fail instead of inventing or backfilling authority. A missing installation
marker must not produce an empty successful export. A genuinely never-written
tenant may use the stored baseline only while its native partition is absent.

## Bounded writer and lock proof

- `apply.go:83` takes `lockMembershipTenant` before create, update, membership,
  owner transfer and archive/restore; `lifecycle.go:230` changes native state.
- `invitation_apply.go:135-143` takes the same tenant row before acceptance's
  retained member insert/reactivation (`:342`).
- `directory_membership_work.go:70` takes it before source-driven grant or
  withdrawal; managed SCIM uses this same locked update state.
- `jit_membership.go:124` takes it before the native first membership insert.
- `sso_provider_deletion_directory_membership_removal.go:145` takes it before
  last-source retained member removal. The source/grant retirement paths also
  retain this lock, but do not change portable data when membership survives.
- Direct provider/team/dynamic-role projection updates change only policy or
  authorization epochs, not the portable membership identity/state/static
  role. They therefore do not need to advance this visibility.

Relevant writer transactions retain the tenant row before their native row
locks until commit. A transactional counter update on that already-owned row
therefore cannot publish before its data or invert two native commit orders.
Database triggers attach to the native tables, not a duplicated command list.

## Adoption and rollout

Compose `PrivacyExportVisibilityMigrationSource{Version: permanentVersion}`
after the installed organization migrations in the existing migration history.
It is a standalone schema prerequisite; do not activate the privacy reader in
the same deploy before successful installation. No existing source or checksum
changes, and there is no down migration.

Installation takes the tenant-lock table's exclusive lock first, then write
fences on the two native source tables. Its two-second lock budget fails rather
than waiting indefinitely; its five-second statement budget bounds qualification
of existing organizations. Existing tenant rows receive a constant bigint
default through PostgreSQL's metadata-only ADD COLUMN path. No constrained
domain is added to the existing table, and no data backfill runs. An untracked
existing organization aborts the whole installation. Large or busy installations
that cannot fit these budgets remain unavailable until a separately owned,
properly planned installation can qualify them; no reader fallback is allowed.

The runner's ordinary backend commits each migration and its ledger row together
(`go-migrations/v3@v3.2.2/postgres/backend.go:703-725`). The atomic command API
can compose migrations in one original transaction; this source must remain the
last schema step in such a batch, so its local short timeouts do not alter a
later owner's work. Either mode retains schema, marker and installed baseline
in the same transaction. The schema must remain after a code rollback. Recovery
is roll-forward: dropping or resetting it would make retained cuts ambiguous.

Every relevant mutation increments the tenant row in the same original native
transaction. A create can increment more than once, and unrelated same-tenant
portable changes can invalidate a subject cut. The counter does not count
commands or events. The range is 1 through 9223372036854775807; overflow aborts
the write rather than wrapping. Policy/authorization-only changes do not advance.

Triggers are SECURITY INVOKER, with an explicit `pg_catalog` search path. This
migration adds no grant, role, SECURITY DEFINER function or new mutation API.
The selected native runtime role needs SELECT on the installation reservation
and SELECT plus UPDATE(`privacy_export_visibility`) on `organization.tenant_locks`,
in addition to its existing native write and function-execution privileges.
The consuming read role needs SELECT on that reservation, the visibility column
and its native projected tables. Missing privileges fail the original native
write or the read; they must never be translated to a successful empty export.
The deployer's existing privilege owner must provide these exact storage grants
through its ordinary policy before this optional feature is activated.

A read must select the native partition and counter in **one SQL statement**.
It must require the marker row, return no qualified result when it is missing,
and compare the selected counter to the saved cut inside that same statement.
For a tenant with no tracker, use the stored marker baseline only after the
same statement proves no native organization exists in that tenant. The native
membership foreign key makes an organization-free partition membership-free.
A known tenant with a never-written subject still uses the tenant's current
counter, not a guessed subject baseline. No read uses FOR UPDATE, changes
isolation, advances the tracker or asks for another lock.

## Execution checkpoint (private preparation)

```xit
[x] Restate the goal, classify the persistence/concurrency change as Tier C
[x] Read the complete prerequisite contract and exact blocking trace
[x] Select exact tracked source in a private archive
[~] Debug a defect first skip: this lane owns the explicitly requested missing producer prerequisite
[x] Establish the relevant writer map and smallest native evidence set
[x] Use TDD and observe the native second-member visibility regression fail
[x] Implement the additive optional visibility owner in exclusively owned files
[x] Run exact-candidate verification under the named Go/PostgreSQL slot
[~] Run independent final-diff review skip: the parent owns review and carry
[~] Verify and deliver through Git skip: the parent owns delivery; no Git mutation in this lane
[x] Keep this checkpoint current through source and evidence handoff
[x] Read the library migration runner and consumer-controlled deployment order
[x] Split schema installation from later reader activation
[x] Bound DDL lock waits and statement work
[x] Avoid data backfill and preserve native stored data
[x] Record migration, native concurrency and privilege evidence
```

RED ran before production source under the parent's exclusive Go/PostgreSQL
lease: `go test -p=1 -tags=integration -count=1 -v -timeout=90s -run
'^TestPrivacyExportVisibilityNativeMetadata$' .` exited 1 after the real native
create/add, at the missing installation relation (SQLSTATE 42P01). The captured
failure is `../evidence/red.log` in the private source archive. Go was 1.27.5 with
private caches and the authenticated exact module proxy. PostgreSQL was a fresh
task-owned UTF-8 18.7 loopback instance, not a shared or production service.

Recorded initdb PID 46269 exited; RED Go PID 47488 exited. PostgreSQL PID 49456
was read back, stopped by SIGINT to that exact PID, and its log confirms clean
shutdown at 02:15:14 EET. The exclusive lease was released after RED. Two unsuccessful nonpersistent PostgreSQL
startup attempts (46736 and 48592) exited before the persistent owned instance.

Final GREEN used the same authenticated module inputs and private caches:

```sh
go test -p=1 -tags=integration -count=1 -v -timeout=5m -run '^TestPrivacyExportVisibility' .
go vet -p=1 -tags=integration .
go mod verify
```

All exited zero. The focused run executed all eight top-level visibility tests
in 3.917 seconds. It proves native owner rename/slug changes are visible to a
second retained member; stale matching-frontier reads reject; foreign tenant
writes and replay do not advance the selected partition; static role changes,
removal and exact-version reactivation retain correct visibility; native
archive/restore advances; and native coordinator failure rolls both data and
visibility back. The two-writer storage proof observes the actual blocking PID
relation on the existing tenant row, then proves each committed name/frontier
pair and rollback without acquiring any read-side lock.

The first GREEN had one test setup error: the fresh-member convenience helper
supplied zero instead of the native retained MemberVersion 3 for reactivation.
Only that request was corrected; production source was unchanged. The final
native run passed on the corrected candidate. The original RED remains intact.

The install test proves bounded lock failure leaves no partial column or
marker, populated install/replay preserves data, absent tenants use the stored
baseline, first native use advances it, and untracked imported rows cannot
install. The catalog confirms bigint `atthasmissing` (no table rewrite), all
three trigger functions are invokers with the fixed search path, and independent
counter/marker mutations reject. Runtime-role ACL composition is documented,
not claimed as verified for an external deployment.

The isolated writer-cost contrast used PostgreSQL 18.7, 10,001 native tenant
trackers and one organization. Actual bound client types were four strings;
the native primary-key plan resolves tenant and organization predicates to
text. Five repeated UPDATE samples ran inside rolled-back transactions with
the same native tenant lock order. Excluding the first planning/function-cache
sample, statement client time was 84.708–88.584 microseconds before versus
104.292–142.458 microseconds after installation. The visibility trigger itself
took 20–35 microseconds, after a 244-microsecond first invocation. Its exact
tenant lookup used `tenant_locks_pkey`, one returned row, six shared blocks and
0.005 milliseconds in the normal planner. This is measured incremental local
storage work, not production throughput or end-to-end command latency. The
new counter adds one nonindexed heap update per changed portable source row;
trigger-internal WAL was not isolated from EXPLAIN's outer-node WAL figures.
There is no new index or membership fan-out, and the original serialization
point is unchanged. Deployment-scale installation duration remains bounded by
the declared timeout, not established by this small source-row fixture.

GREEN Go PIDs 74931 (initial) and 76043 (final), vet 77395 and module verification
79107 all exited. Native fixture databases and fixed audit roles were each
queried absent before PostgreSQL PID 74870 was read back and stopped by SIGINT.
The shutdown log confirms completion at 02:25:32 EET; the exclusive heavy lease
was then released. `gofmt -l` and whitespace checks were empty. A Git-blob hash
comparison proves all 532 original tracked blobs are unchanged at the exact
base; only the five new visibility-owned files exist as source changes.

Final logs are `../evidence/green-final.log`, `../evidence/vet.log` and
`../evidence/modules.log` in the private archive. This is a tested producer
prerequisite, not reader adoption, independent review, a public consumer
qualification, a complete M37 privacy export, a push, or a release. The parent
owns those next boundaries. No production service or data was accessed.

After verification and confirmed server shutdown, the exact task-owned runtime
directory (build/module/temp caches and PostgreSQL data, approximately 1.3 GB)
was removed. Only the bounded 5.9 MB source/evidence archive remains for parent
review and carry. No user or shared cache/service was removed.
