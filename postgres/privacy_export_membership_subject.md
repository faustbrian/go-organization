# Optional all-state membership subject index

`MembershipSubjectIndexMigrationSource` adds only the nonunique B-tree
`organization.organization_membership_subject` on
`organization.memberships(tenant_id,user_id,organization_id)`. There is no state
predicate, covering payload, backfill, default selection, reader or privacy
export activation. The original active-only `organization_member_user` index
and every installed migration checksum remain unchanged.

The original primary key leads with organization ID. It cannot provide the
same ordered complete-subject access path. The existing subject index omits
retained removed memberships. A state predicate on a future complete-subject
reader would hide retained rows, rather than make the old partial index a
valid replacement. The new key uses the native `identity.directory_id` C
collations and preserves bytewise organization order within one exact tenant
and subject. It adds no cross-tenant or subject-discovery authority.

## Schema-first rollout

Allocate one permanently unused positive migration version no greater than
`math.MaxInt64`, later than the installed organization history. Append the
loaded source to that exact existing `go-migrations/v3.Runner` namespace and
history. Do not edit old versions or relocate/adopt the ledger. Install this
optional schema predecessor in an earlier deployment than any new reader that
requires it; existing readers and writers need no change.

The source returns one `TransactionModeNone` migration containing exactly one
`CREATE INDEX CONCURRENTLY` statement. Run it through the deployment migration
owner, never inside an application transaction or a transactional migration
batch. Use a dedicated migration connection and finite operation/lock budgets
chosen for the actual table and long-transaction exposure. Account for the
native runner/backend's finite default statement timeout when sizing the build
budget; a timeout is a failed build, not a successful skip.

Concurrent creation permits ordinary reads and writes. It still takes a
`SHARE UPDATE EXCLUSIVE` table lock, can conflict with DDL or another concurrent
build on this table, and waits for older writers/snapshots. It scans the retained
table and consumes I/O, CPU, sort/WAL and disk space. Schedule only this one
build on the table and reserve space for the new index alongside every old
index. No production table size, duration, workload frequency or headroom is
established by the local synthetic fixture; the deployment owner must size
those before selecting the optional migration.

After the runner reports success, inspect the exact installed index before
enabling a dependent reader:

```sql
SELECT i.indisvalid, i.indisready, i.indisunique,
       pg_get_indexdef(i.indexrelid) AS definition,
       pg_relation_size(i.indexrelid) AS bytes,
       pg_get_expr(i.indpred, i.indrelid) AS predicate
FROM pg_index AS i
WHERE i.indexrelid =
      to_regclass('organization.organization_membership_subject');
```

Expect one valid, ready, nonunique B-tree, exactly those three native columns
in order and no predicate. Absence, a different definition, an invalid/not-ready
index or a dirty ledger is not installed success. The source deliberately has
no `IF NOT EXISTS`; an unrelated or invalid same-name index must fail instead
of being adopted. Preserve the runner's exact source/checksum identity on replay.

## Interrupted-build recovery

Stop dependent-reader activation. Inspect both this exact index and the exact
runner status/dirty record; do not infer completion from an error, a timeout or
the name's existence. If the build is still active, leave it with its migration
owner; the recovery below is only for a terminated build.

For a confirmed invalid/not-ready index with this exact identity, the authorized
deployment operator removes only that inspected index, outside a transaction:

```sql
DROP INDEX CONCURRENTLY organization.organization_membership_subject;
```

Confirm its absence. If the runner retained this migration as dirty, use its
existing `NewRecovery`/`Runner.Recover` API with the original allocated version,
the exact loaded migration checksum and `RecoveryMarkRolledBack`, only after
confirming the index's effects are fully removed. This explicit recovery does
not execute SQL. Do not edit ledger rows by hand, change checksums, baseline
over the failure or use `IF NOT EXISTS`. Retry the same original history with
`Runner.Up`, then recheck validity, readiness and exact definition.

If inspection instead proves the exact intended index fully valid/ready after
an uncertain acknowledgement, the deployment operator must reconcile the
checksum-matched dirty record through the runner's explicit
`RecoveryMarkApplied` decision; do not drop a valid index blindly. A different
same-name definition needs separate resolution and must never be marked applied.

Rollback is application-only: stop the dependent reader and retain this
additive index and installed history. This source has no down SQL. Any later
removal is a separately reviewed concurrent migration, not an automatic rollback.

## Evidence and limits

The focused integration fixture uses only synthetic local identities. It
compares normal-planner baseline/candidate reads for bounded dense, sparse,
absent and other-tenant subject partitions; retains active and removed rows;
records native pgx parameter types, plans, repeated timings and physical index
size; and exercises an ordinary writer during a blocked concurrent build plus
interrupted invalid-index recovery. These establish the optional access path
under the measured fixture, not deployed latency or workload-wide net benefit.

On 2026-12-16, Go 1.27.5 and local UTF-8 PostgreSQL 18.7 passed that cohort over
12,835 native membership rows. Native pgx bindings were `(string,string,int32)`
with PostgreSQL parameter OIDs `(25,25,23)`; no planner settings were forced.
The sparse three-row subject changed from a scan/sort using 147 shared blocks
to the new index using three; the absent subject changed from 147 to two.
Three warm query-and-transfer samples were 230–288 microseconds before versus
39–42 afterward for the sparse case, and 234–235 versus 39–44 for absence.
The bounded dense case retained 256 active/removed rows with shared blocks
11 before and seven afterward; its client samples varied from 146–378
microseconds after installation, so this is not a general latency-speedup claim.
The measured additional index was 770,048 bytes, retained alongside the unchanged
770,048-byte active-only index. Both the exact installed-history replay and the
physical invalid-index/checksum-bound dirty-ledger recovery passed. These are
synthetic warm-cache observations, not production capacity or growth estimates.

Every membership insertion/deletion maintains one additional B-tree. Role/state
updates do not add an indexed-column dependency; indexed-key changes and
existing index predicates still affect maintenance/HOT eligibility. The key is
nonunique and has no `INCLUDE` columns; no compression or deduplication savings
are assumed. Production WAL/vacuum/cache effects and long-term growth require
the actual deployment workload, not a projection from synthetic timing alone.

This schema predecessor does **not** establish a complete organization-visible
subject lifecycle frontier, stage immutable fragments, or satisfy the privacy
export contributor contract. Those native-cut and reader owners remain separate.
