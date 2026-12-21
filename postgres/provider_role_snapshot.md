# Selected OAuth2 provider-role snapshot persistence

Select this owner only for the explicit provider-attested role-bearing endpoint
snapshot contract accepted by root `OAuth2ProviderRoleGrantSet`. No current
generic or named provider is implied to supply that contract. SSO remains the
owner of endpoint authentication, role mapping, provider policy and original
proof freshness; callback/account observation time never substitutes for the
original positive, whole-second snapshot time.

## Schema before selection

Install the existing `ProviderRoleGrantMigrationSource` first. Choose unused,
increasing versions for `ProviderRoleSnapshotMigrationSource.Version` and
`ValidationVersion`. Commit expansion first, then validation separately, before
enabling the selected snapshot owner. The library never runs these migrations
implicitly. Missing snapshot schema fails the selected preparation; it does not
fall back to issuer storage.

Expansion adds an issuer default evidence kind and nullable endpoint contract,
policy and snapshot time. It permits a null issuer time only under a distinct
exact-one-kind constraint. Existing rows retain issuer time without a backfill
or rewrite. One metadata-only ALTER uses a two-second lock budget and adds the
constraint NOT VALID; validation is a later transaction. No index or grant
backfill is needed. Both steps are forward-only: disable the selected writer to
roll back application adoption, retaining schema and historical evidence.

## Original callback owner

`NewOAuth2ProviderRoleSnapshotUpdate` consumes only the opaque root snapshot
grant set and original member observation. `PrepareOAuth2ProviderRoleSnapshotUpdate`
reads the exact retained snapshot profile on primary storage and predicts the
organization version. Its distinct `Field()` must be frozen into the original
callback command before reservation. The new native update cannot be converted
to the legacy issuer update.

In the original registered enterprise OAuth2 callback, call
`ApplyOAuth2ProviderRoleSnapshotUpdate` after native session locks and before
the first organization fence. It requires the existing linked OAuth2 account
fence, exact command intent, current member/provider epochs and the same original
Work. It reuses the established provider-owned writer, role validation,
authorization reconciliation, aggregate version prediction and ordering.
Propagate every error for whole-Work rollback and retain SSO's final checks and
the original coordinator recovery. No account, membership, session, transaction
or second grant engine is created.

## Compatibility and evidence

Legacy issuer constructors, intent bytes, statements and unexpanded-schema use
remain unchanged. The issuer checkpoint decoder refuses a snapshot's null
issuer time, and its old upsert cannot replace snapshot evidence. Snapshot
preparation/write refuses issuer rows, contract changes, policy/time regression,
and equal/older original flow. There is no implicit evidence-kind migration.
The already-selected effective permission reader continues to use committed
provider-owned roles under its existing member, source-generation and mapping
fences; no alternative permission projection is introduced. Direct/team grants
retain their separate ownership.

Focused synthetic store tests execute the exact production statements and
typed bindings against real PostgreSQL, exercise populated forward migration,
checkpoint decode, SQL ordering, rollback and shared permission projection.
They do not construct registered callback Work or establish an OAuth2 callback
commit, endpoint interoperability or full journey qualification. That original
callback proof remains downstream until SSO selects this snapshot profile.
