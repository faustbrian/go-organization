# Selected organization fields

`NewOrganizationFieldsService` composes the existing organization service and
the public Identity resource attribute processor for organization metadata only.
It adds typed `PrepareCreate`, `PrepareUpdate` and `Get` profiles using the same
canonical operations, current sessions/membership, manager write policy and
aggregate versions. `Organization` remains comparable; `OrganizationFieldsView`
returns its ordinary scalar snapshot and field projection separately.

The initial closed profile accepts at most 16 declared string/bool/int64 fields,
64-byte field names and 8192 accounted named-scalar bytes, including the selected
schema header and per-field names/values. Updates must also keep the merged
stored projection within that bound. The existing
4096-byte UTF-8 string limit remains, and PostgreSQL-unrepresentable NUL is
rejected. Lists, timestamps, indexed or secret fields and user-self write classes
are explicitly unselected. The native command envelope remains independently
bounded; a field ceiling is not a promise that every transport/configuration
combination fits its 128 named-scalar maximum.

The schema, defaults, input/output permissions, administrator/system write class,
sensitivity and normalization are declared with Identity's existing types.
Field values use its lossless zero/false/empty semantics and public preparation
and projection APIs. Only create fills omitted defaults. Update retains omitted
values; a field-only update must change an actual normalized current value.
Identical metadata and fields return `ErrConflict`, not an invented transition.
Existing manager/session/version checks are not weakened by field selection.

The exact schema ID, migration version and declared-schema fingerprint are part
of every selected command. Callback behavior is immutable composition governed
by that schema and the existing organization policy version; changing it requires
an explicit version change. Values map to individual `FeatureText`, `FeatureBool`
or `FeatureInt64` entries, with ordinal field names and a closed header. They are
never hidden in an arbitrary JSON command blob. JSON encoding is used only to
hash the already-typed bounded schema declaration.

Typed create/update commands select the distinct `organization-fields` schema.
An older fixed-field adapter therefore rejects them instead of silently omitting
their values. A native contributor must explicitly register and decode that
schema in addition to its unchanged legacy descriptor. Unselected commands emit
no fields and retain their original binding/schema framing.

`OrganizationFieldsReader` is an additive capability of the existing primary
repository. It transfers one current organization/member generation plus the
separate stored field profile and values. Get applies current output policy and
redaction, reauthenticates and reads the same owner again before disclosure.
Changed metadata or values, a schema mismatch, stale session, cancellation or
unavailable owner yields no partial projection. A zero stored profile with no
values is an older organization without selected fields; reads never invent
defaults for it. Changing a nonzero stored schema requires an explicit migration.

This root profile alone does not provide durable field storage. The native owner
must install its optional forward schema, compare the exact profile, bind all
scalars into the original command, merge fields and repeat no-op/version checks
on the same Work, and retain the existing audit and outcome protocol. No HTTP
route or Reference deployment default is introduced here.
