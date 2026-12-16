# Native static organization privacy subject reader

Private input is the reviewed organization visibility producer
`4a6216a641323bbc14eb0295a7cc0c53cebcdd75`, including the retained membership
subject index from `24ff6d0b2b560d81e3c2ca712e5440294fb5012d`. This lane owns
only new `postgres/privacy_export_subject*` source/tests/docs in the assigned
private archive. No shared source, Git index, branch or remote may change.

The requested Tier C behavior uses the existing installed positive tenant
frontier, never user lifecycle position, aggregate version or a guessed empty
baseline. Each cut/fragment statement reads that frontier and the exact native
all-state subject partition together, bounded by configured memberships plus
one. The fragment statement also compares the saved frontier in its snapshot.
Unknown, changed, over-limit or unqualified data fails rather than truncating.

The frozen finite profile exports native organization id/name/optional slug
and retained membership id/organization id/static role. In a sealed tenant
and subject scope, native organization ID is a lossless membership ID for the
native `(tenant,organization,user)` key. No new identity or timestamp is minted.
It is not a globally unique membership identity. It stays stable through static
role/state changes and retained reactivation within that sealed scope.
Both active and removed memberships remain represented; native state qualifies
data and visibility but is not an unsupported portable field.

Direct custom roles, team roles, provider roles and directory-derived custom
role assignments are materially different native state. Their writers change
policy/authorization epochs, not the installed portable tenant counter. The
same data/frontier statement therefore checks actual scoped retained/current
assignment evidence. Installed empty schemas qualify; another subject's or
organization's assignments do not independently reject the selected partition.
Scoped nonstatic evidence cannot be silently reported as a combined all-role
projection. Direct roles and retained team memberships lack an all-state
member-first index: their native organization-first PKs permit a bounded
65-row prefix. A prefix of at most 64 proves its absence result; 65 is
inconclusive and fails closed rather than scanning the organization. Dense
prefixes need a separately owned retained-member access path. Provider grant
keys permit an exact subject prefix, bounded to 65 retained provider rows;
directory team-role keys permit an exact one-row existence probe. These are
explicit cohort limits, not a claim that dynamic-role export is implemented.

Two shapes were considered: separate frontier/data statements versus one
subject-indexed statement. Shared organization metadata is not protected by
the privacy Work's user lock, so the former can stamp new names with an older
counter. The latter is required. No reader adds locks, SQL writes, another
transaction or mutable-current fallback. Genuine encrypted staging uses only
the published original `PrivacyExportFragmentWork.Stage`.

The pinned `go-identity/postgres` revision `9e89edd27048` already exposes genuine
CutWork/FragmentWork/Stage, so no dependency bump is currently needed. Its
public privacy command requires all 23 semantic owners. The existing native
Organization fixture can prove storage, mutation and bound behavior but cannot
manufacture an authorized privacy Work. Same-Work composition proof must use
an existing genuine full-owner fixture, not fake owners or forged handles.

```xit
[x] Restate the goal and select the finite Tier C static native subject profile
[x] Read the canonical portable schemas, installed producer and public Work
[x] Select the private exact reviewed source without changing shared Git
[~] Diagnose a defect first skip: this is the newly authorized reader feature
[x] Establish actual native writer/cohort and consumer boundaries
[x] Prepare and observe the first source-symbol RED before production source
[x] Implement the bounded one-statement reader and canonical Stage adapter
[x] Execute focused native and performance verification under named leases
[~] Independent review and delivery skip: the parent owns integration and review
[x] Keep the handoff current and preserve peer-owned work
```

## Executed evidence and bounded claims

The first source-symbol RED ran before production source was added:

```sh
go test -p=1 -count=1 -run '^TestPrivacyExportSubjectContributorBoundary$' .
```

It exited 1 for the missing new configuration and constructor symbols. This
is compile-boundary RED, not a native behavioral failure. `reader-evidence/red.log`
retains its complete output; Go PID 1190 exited before that light lease was
released. No service was started for it.

The first native run passed its behavioral assertions but its normal plan
exposed an unbounded metadata side: the flattenable join hashed all 12,000
tenant organizations, including for a three-membership page. The existing
plan test gained a causal assertion on organization rows examined. Its fresh
RED against unchanged production source exited 1 with 12,000 examined versus
at most 3. That original data-bound implementation was not sufficient.

The correction is a parameterized LATERAL unique-key probe with LIMIT 1 per
selected organization. The LIMIT prevents join flattening; no planner flags,
index replacement, new schema or special fixture planner settings were used.
The final focused commands were:

```sh
go test -p=1 -tags=integration -count=1 -v -timeout=5m -run '^TestPrivacyExportSubject' .
go vet -p=1 -tags=integration .
go mod verify
```

All exited zero. The final native cohort ran nine top-level tests, including
three schema subcases, in 3.299 seconds. It covers actual other-member native
rename/slug drift, static role change and retained removal, positive qualified
absence, foreign scope, missing prerequisites, changing optional schema,
row/byte caps, read-with-writer-lock/rollback, installed empty role schemas,
native direct/team assignment denial and retained direct-role denial. Provider
role-set classification uses controlled native source-storage rows, not an SSO
admission claim. The installed empty directory-role schema is executed; its
positive scoped-evidence guard is source-traced, not a composed SCIM journey.

The exact two-query catalog/data read plus canonical encoding was measured with
PostgreSQL 18.7, UTF-8, the default planner and the existing synthetic retained
membership corpus (12,835 memberships). Native data bindings have server OIDs
`[25,25,1700,23]`: text tenant, text subject, numeric expected cut and int4 page
cap. Catalog discovery has no bindings. The all-state index is selected by
the normal planner; the original active-only index is not substituted.

| Actual scoped case | Native memberships | Fragment bytes | Metadata rows examined | Full storage-read/encode samples |
| --- | ---: | ---: | ---: | --- |
| Sparse retained subject | 3 | 556 | 3 | 788.875 / 331.334 / 296.125 microseconds |
| Dense subject | 320 | 56,961 | 320 | 939.875 / 957.917 / 950.375 microseconds |
| Distinct tenant | 256 | 47,361 | 256 | 632.709 / 598.292 / 571.208 microseconds |
| Absent subject | 0 | 0 | 0 | 134.708 / 109.375 / 94.209 microseconds |
| Over-limit subject | Unavailable at 513 | 0 | 513 | 881.625 / 839.667 / 829.042 microseconds |

The cap for these cases is 512 memberships plus one sentinel row. The dense
over-limit subject has 12,000 native memberships; the final measured plan reads
513 memberships and 513 metadata rows, not a tenant-wide metadata hash build.
Samples include first-call planning/cache overhead rather than removing it. A second
normal-plan case retains 5,000 bindings outside the selected organization and
65 in its ambiguous organization prefix, uses the native role-binding PK and
rejects only the unqualified bounded prefix. These are isolated storage and
encoding measurements, not production throughput, public admission or encrypted
staging latency.

Terminal raw logs are `reader-evidence/metadata-bound-red.log`,
`reader-evidence/green-final.log`, `reader-evidence/vet-final.log` and
`reader-evidence/modules.log`. Final check logs include their actual terminal
exit codes. Final native Go PID 36813, tagged vet PID 39150 and module verify
PID 40137 exited zero. Earlier native PID 27060 and causal RED PID 34907 are
retained separately; no superseded result is described as the final result.

Initdb PID 26917 exited. The first server startup PID 27001 failed because
the assigned private socket path exceeded PostgreSQL's 103-byte limit; the
owned loopback-only server used no Unix socket. PostgreSQL PID 27894 was read
back and stopped with SIGINT after both task fixture database and fixed audit
role counts were confirmed zero. Its log records clean shutdown at
02:56:24 EET. The exclusive Go/PostgreSQL lease was released after the terminal
checks. No live/shared database, credentials, source or Git state was changed.

## Remaining boundaries

The Stage call is implemented against the genuine published Work, but this
Organization adapter has no full 23-owner privacy-admission fixture. Its native
tests use the real data query/decoder through test-only exports and public
zero-Work denials; they do not forge Work or prove positive encrypted staging.
That separately owned Identity/Reference composition, release qualification,
shared integration and delivery remain unclaimed. The reader also does not
implement combined dynamic-role portability; scoped material assignment data
and inconclusive retained-prefix probes remain explicitly unavailable.

All 541 original tracked blobs match exact producer `4a6216a`; no dependency
pin or sum changed. This candidate adds only six Go/test files and this
same-prefix document. Independent review and source carry are parent-owned.

After terminal verification and confirmed server shutdown, the exact task-owned
runtime directory (Go/module/temp caches and PostgreSQL data, approximately
1.3 GB) was removed. Source and raw evidence remain for parent review/carry;
no shared service, original checkout or user cache was removed.
