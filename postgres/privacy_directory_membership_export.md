# Native directory source-membership privacy projection

This opt-in reader is prepared against Organization
`39449fd31e6843b726dc2a7f05e5dc1cbbe1868d` and published Identity root/postgres
`cc610231b137a1e1e20998b924ec870eeb6c86a8`. It changes only new
`privacy_directory_membership_export*` files. Ordinary Organization writers,
the static Organization reader, migrations and default composition are unchanged.

## Selected consumer boundary

Construct `NewPrivacyDirectoryMembershipExportContributor` with explicit
`PrivacyDirectoryMembershipExportConfig` limits. Its descriptor is the separate
semantic owner `scim/organization`, contract
`scim/organization/privacy-cut-v1`, version 1. The composition root must register
it in the existing immutable registry and select the existing staged-subject
projection. Construction does not activate a complete privacy export.

The data model is one retained `organization.directory_team_grants` source key,
optionally joined to its exact `directory_team_role_grants` selection. The V1
membership row contains:

- `id`: the existing `DirectoryTeamGrantScope.RecordID()` over the complete
  case-sensitive native scope, not a synthesized roster identity;
- `organization_id`: the persisted native organization ID;
- `roles`: zero or one exact optional native role ID, never a label or permission
  inference. An empty non-nil array is supported by Identity V1;
- no `created_at`: the native grant/selection schemas have no creation time and
  the V1 field is optional.

Direct `directory_membership_grants` are not read or duplicated. That native
producer creates or withdraws the canonical static organization membership,
which belongs to the separate `organization` projection. Local team memberships
also remain distinct from directory source contributions.

## Producer and lifetime prerequisites

The committed SSO implementation inspected at
`4ddcc8db21ba317525967d7d3096cfcbb21fb115` has an actual SCIM producer, not merely
an SSO-named table. `DirectorySyncGroupEdgesConfig.Source` in
`postgres/directory_sync_group.go` requires a concrete
`*scim/postgres.GroupsService`; `prepareChild` builds the existing native scope
and binds the target user. `directory_sync_group_child.go` admits and fences
that SCIM source and writes the grant or combined optional role in the original
Work. A provider label alone does not establish this provenance.

Only a qualified always-tracked native cohort may select this reader. Every
source creator, role-selection writer and withdrawal must keep the original
target-user lock and enable `CoordinatorConfig.TrackLifecyclePositions` before
its first directory contribution. Installing the position table or seeing a
positive position does not qualify previously untracked/imported directory
history. This adapter does not invent an enrollment marker or a second journal.

The separate prepared SSO test source
`privacy_directory_membership_export_producer_integration_test.go` starts with
no directory contributions, enables tracking on both actual public directory
writers, and exercises membership creation, explicit native role selection and
change, original-command replay, and real SCIM edge/native role withdrawal.
Earlier local membership and SCIM-resource fixture setup is not claimed to be
tracked export data. That test has not run yet.

Native role withdrawal is not role history: `persistDirectoryTeamRole` in
`postgres/directory_team_role_write.go` deletes the optional selection after its
same-Work grant update. The original SSO child binds the target user, so the
qualified tracked writer advances that user's position with the mutation.

The provider-retirement exception is explicit. SSO's
`provider_deletion_session_ack_work.go` binds its operator as `UserID`, while
Organization's `RetireSSOProviderDirectoryTeamGrant` only makes the exact parent
grant inactive and advances its version. It retains optional role metadata.
The reader therefore rejects any retained role with inactive or mismatched
parent/source versions; it must not replace that unsupported selection with an
empty success or claim historical roles. For a membership-only row, retirement
changes no portable field: the same retained scope still has `roles:[]`.
The inspected native production paths do not delete the retained parent grant.

## Bounded existing-key design

Two shapes were considered: introducing another subject-first grant index, or
using the existing retained membership subject index and bounded native source
prefixes. The latter preserves the assigned no-schema/no-writer boundary.

The actual source statement verifies the existing all-state
`organization_membership_subject` access path in a materialized installation
row, including an explicit empty-subject sentinel. It inspects at most the
configured organization count plus one. For each selected organization it
materializes at most the configured source-key prefix plus one before filtering
the subject. A dense/inconclusive prefix is unavailable, not an absent result.
Optional role selection uses an exact subject/source primary-key probe.
Source/member or source/role epoch mismatches deny. Output bytes are bounded
during reading and encoding; canonical rows are ordered by their native opaque
IDs before staging.

The adapter holds no pool, transaction, asynchronous work or authority copy.
Both callbacks borrow only the original privacy invocation's bounded query
handle. They require the authentic tracked-user position, and fragment capture
rechecks its exact saved value before using the existing `Stage` method.

## Evidence and remaining boundaries

The compile-boundary RED ran before production source was added. With actual
published Identity root/postgres `v0.0.0-20261216005753-cc610231b137`, public
proxy/sumdb verification and private caches, the exact focused unit command was:

```sh
go test -mod=readonly -modfile=/Users/brian/.cache/golib-identity-goal.aNm89HTt/m37-directory-membership-red.Kfuo1xVg/red.mod -p=1 -count=1 -timeout=2m -run '^TestPrivacyDirectoryMembershipExport' .
```

RED exited 1 for the missing new constructor/configuration/encoder symbols,
not an unrelated dependency or fixture failure. GREEN exited 0 on the new
reader and portable unit tests; the package reported 0.300 seconds. The logs
are retained in `m37-directory-membership-red.Kfuo1xVg/red.log` and
`m37-directory-membership-green.1XYftgGq/green.log` under the task cache root.
All recorded Go/runner processes are terminal and their disposable caches have
been removed.

The focused tagged native unit/storage/plan selection passed in 1.655 seconds
against an isolated PostgreSQL 18.7 UTF8 fixture, and focused non-plan race
coverage passed in 2.578 seconds. Tagged compilation, vet and module verification
also passed with the published Identity pins above, no workspace or replacement.
The storage tests prove only the query/decoder boundary; their retained snapshots
do not establish SCIM admission or tracking.

The actual statement was prepared with native binding types
`(string,string,int32,int32)` (PostgreSQL OIDs 25/25/23/23) over 12,000 native
organizations in one tenant, 256 in another, and a 10,000-source dense prefix.
All five sparse/dense/no-match partitions passed their examined-work bounds
using normal plans and existing indexes, without forced planner settings.
Three repeated query/transfer/decode timings and complete JSON plans were
retained; measured plan execution ranged from 0.047 to 1.716 milliseconds.
These are local synthetic storage measurements, not production latency.
Raw `native.log`, `race.log`, selected manifests and the terminal receipt remain
in `m37-directory-runtime-ready.QslstQS9/directory-native-pg` under the task cache
root. The runner and PostgreSQL are terminal; owned caches and fixture resources
were removed. Independent native source review found no material issues.

Actual SCIM tracked-producer acceptance and genuine Stage/composition have not
run. The separate producer test remains prepared but unexecuted; native storage
and plan evidence must not be presented as proof of that producer boundary.

The ordinary static Organization reader deliberately denies scoped directory
role evidence. A compatible selected Organization composition/profile remains
parent-owned and unresolved. This separate contributor must not silently omit
those roles or be described as a complete all-owner export while that static
profile is selected.
