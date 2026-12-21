# Native organization fields

This explicitly selected profile persists only the root's ordinary organization
string/bool/int64 fields. It does not add fields to members, invitations, teams
or roles, change the comparable `Organization`, or add HTTP/Reference routes.

## Composition and rollout

1. Allocate `OrganizationFieldsMigrationSource.Version` after the installed
   organization history and apply it through the existing migration runner
   **before** selecting fields. It creates empty profile/value tables with
   primary/FK/ordinal constraints, local 2-second lock and 5-second statement
   timeouts. No legacy table/checksum is altered and no data is backfilled.
2. Set `ContributorConfig.OrganizationFields` to the root's explicit
   `OrganizationFieldsConfig` with its exact declared schema, normalization,
   validation, redaction and registered reasons. Rebuild the existing contributor
   registry/coordinator/service with that immutable configuration. Policy ID,
   revision and canonical resource validation remain those of the existing core.
3. Use `Service.PrepareCreateFields`, `PrepareUpdateFields` and
   `GetOrganizationFields`. Execute the returned preparation through the same
   `Service.Execute`; retain its original `Recovery` for native reconciliation.

The root's [selected profile](../docs/organization-fields.md) owns field types,
limits, presence/defaults and policy. The native public integration walkthrough
is [the ordinary roundtrip](organization_fields_integration_test.go). It covers
create defaults, explicit false, field-only replacement, omitted-value retention,
exact replay/recovery and current-member read/management denial.

The same participant registers both original descriptors and the distinct
`organization-fields` create/update schema. The original methods remain raw and
unselected, even when field support is configured; they neither require the new
tables nor overwrite selected values. An older/unconfigured mapper rejects a
typed preparation instead of dropping fields. The complete named scalar header,
schema ID/version/fingerprint and every typed value enter the original keyed
native command; no arbitrary JSON payload is used.

The existing aggregate lock and expected version fence the merge and no-op
decision. Omitted update values survive, and the merged projection must still
fit the root's 8192-byte accounted scalar budget. An identical metadata/field
replacement conflicts. Aggregate successor, fields, journal, protected audit and
lifecycle effects commit on one original Work; audit/outbox records do not copy
field contents. The native rollback test exercises a failing existing outbox
effect and verifies that both fields and aggregate version roll back.

The reader reuses current primary organization/member metadata, reads at most
16 values by tenant/organization, and fences metadata again before returning to
the root's policy/redaction and final current-read checks. Missing stored profiles
remain absent; no read-time defaults or data migration are invented.

A failed installation must be rolled forward before enabling typed methods.
Reverting code or disabling selection preserves the additive tables and all
legacy paths, but retain the matching schema/configuration/registrations while
supported typed command recovery is needed. There is deliberately no destructive
Down or automatic schema change for a different nonzero stored fingerprint.

## Bounded query evidence

`TestNativeOrganizationFieldsMaximumAndBoundedQueryPlans` uses the real native
max16 create and field-only update, plus an analyzed isolated PostgreSQL18.7
fixture with the selected 1000-organization ceiling and 16,000 scalar rows.
The separate tenant contains a genuine current organization with no profile.
These are controlled query populations, not a bulk writer-quota admission claim.

The actual source SELECT is captured with string/string arguments. Its plan uses
the profile primary key for one row and the value tenant/organization/ordinal
index for 16 rows; the absent-profile case returns zero. Each native primary
field read uses three pgx calls including its two existing metadata fences.
Three warm samples measured 0.241–0.630ms for max16 reads and 0.190–0.246ms for
absent profiles; SELECT execution was 0.013–0.014ms and 0.005–0.006ms respectively.

The unchanged production INSERT/UPSERT statements and actual scalar argument
builder are measured in rolled-back transactions for existing/new profile/value
rows and string/bool/int64 arms. EXPLAIN uses exactly Work's primitive binary
OID profile, including text25 identifiers converted to the installed directory
domain, int2 ordinal, int8 scalar/version, bool, bytea and inactive null arms.
This avoids substituting the driver's inferred domain parameter types. Point
writes measured 0.015–0.080ms; the observed max16 native prepare+commit was about
28ms for create and 16ms for update. Plans, bindings, actual column/index types,
rows, loops and buffer work are emitted by the focused test.

Measurements used local warm cache with no concurrent load. They establish the
bounded selected paths, not a production-scale, throughput or improvement claim.
