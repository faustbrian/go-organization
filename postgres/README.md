# go-organization/postgres

## Selected team typed fields

The opt-in [ordinary team field profile](team_fields.md) adds original-key
typed create/update and a separate current field view on the existing native
team owner. Apply its additive migration before selecting
`ContributorConfig.TeamFields`; legacy raw team behavior stays unchanged.

## Selected organization typed fields

The opt-in [ordinary organization field profile](organization_fields.md) adds
typed create/update/get using the same native command, version, Work and audit
owners. Apply its additive migration before selecting
`ContributorConfig.OrganizationFields`. Existing raw methods remain unchanged.

## Native operation team list

`OperationService.ListTeams(ctx, organization.TeamReadRequest{...})` uses the
same selected team configuration and current primary reader as `Service.ListTeams`.
Owners and administrators can list the organization's teams with a 1..100 limit
and an exclusive team-ID cursor. Ordinary members use `ListMyTeams` instead;
organization-wide listing does not grant team membership. Tenant, current
session, organization membership and authorization checks remain native.
No additional migration, request key, command or HTTP route is introduced.

The genuine password consumer's team-create profile uses this operation facade
for its subsequent team read and checks denial for a genuine nonmember.

## Explicit active-team preference

Select `ContributorConfig.ActiveTeam` and the matching `TeamSelectionSessions`
password browser reader before calling `OperationService.TeamActiveSet`. Apply
the session owner's `TeamSelectionMigrationSource` for the same session schema.
Pass the original cookie, stored synchronizer, explicit team or clear, and
the original key. Supply the trusted shared safe-rate callback, which runs
after current caller admission. A selection requires current own-team
membership; it confers no permissions and does not change session freshness.
A matching key recovers the original outcome and reads the current preference
without reapplying the command. Selected-organization browser sessions and
other authentication methods are not admitted by this profile.

## Explicit OTP and magic-link reads

Select `NewOTPReader` or `NewMagicLinkReader` with its corresponding native
session configuration and current authorization policy. Install the selected
session owner's migration history before use. The adapter does not attempt a
password fallback, modify session state, or mount HTTP routes.

## Opt-in passkey-only reads

`NewPasskeyReader(pool, PasskeyReaderConfig{Core: coreConfig,
Session: passkeySessionConfig, Authorization: policy})` returns a separate
read-only owner exposing only `Get` and `ListMembers`. `Session` is the existing
`session/postgres.PasskeySessionServiceConfig`; set its trusted deployment,
policy namespace, audience and RP namespace, and supply the passkey adapter's
`NewSessionAuthority` for the same primary database and selected RP. The native
session owner validates the actual passkey credential mapping and original
passkey and known-empty factor generations. A present factor binding is the
known-empty fence, not MFA completion; it must not be stripped or fabricated.

Install the existing selected identity, authorization, MFA, passkey, session
and organization histories before enabling this profile. Supply an
`organization.PasskeyReadRequest` with the exact tenant, explicit organization,
correlation ID and actual `session.CredentialCookie`. Construct the credential
with `session.NewCredential(session.CredentialCookie, token)` from the issued
passkey-only cookie; never relabel transport. Existing transport code remains
responsible for source parsing and mixed-source rejection. No HTTP is added.

`Get` requires zero limit/cursor; `ListMembers` accepts 1..100 and the existing
exclusive user cursor. Reads require current native session authority, current
actor membership and exact operation policy at the organization's current
policy version, and recheck the original exclusive session deadline before
releasing a view. Password, completed-MFA passkey, organization-bound and bearer
profiles are rejected without fallback. Unavailable authority fails closed;
no read proves fresh authentication for mutation. The borrowed pool, authority,
clock and policy must outlive concurrent calls; no resources or goroutines are
owned. Existing password/MFA, legacy Service, mutations and active selection are
unchanged. No new schema or migration is needed.

## Opt-in ordinary social OAuth reads

`NewOAuthReader` uses the caller's existing native session repository,
validation settings and `oauth` / provider / `identity/oauth` admission
profile. The selected owner checks the linked provider credential and the
known-empty current factor fence; no OAuth login, exchange or refresh runs.
Install the selected identity, authorization, MFA, OAuth session and
organization histories before use.

Call Get or ListMembers with an `organization.OAuthReadRequest` carrying the
original cookie credential, exact tenant and explicit organization. The
reader uses current membership and per-operation authorization and does not
extend session evidence. It does not accept a bearer, password, completed
MFA, enterprise SSO or organization-bound session. Use the existing members
API for mutations.

## Opt-in completed password/MFA reads

`NewMFAPasswordReader(pool, MFAPasswordReaderConfig{Core: coreConfig,
Session: passwordSessionConfig, Authorization: policy})` returns a separate
read-only owner exposing `Get`, `ListMembers` and `ListOrganizations`. The session profile must
be `password`, credential kind `CredentialPassword`, owner `identity/password`,
and the existing deployment, policy namespace and audience. This composes
`session/postgres.NewSelectedSessionService` with only `MFAPassword` selected;
there is no fallback to ordinary password authority.

After installing the existing selected identity, password, MFA, session,
authorization and organization histories, supply an
`organization.MFAPasswordReadRequest` with the exact tenant, explicit organization,
correlation ID and native `session.CredentialCookie`. Construct the credential
with `session.NewCredential(session.CredentialCookie, token)` from the actual
completed-MFA cookie token; never relabel a bearer as a cookie or a cookie as a
bearer. Transport parsing and rejection of mixed sources remain the caller's
existing transport boundary. This module adds no HTTP handler.

`Get` requires zero limit/cursor; `ListMembers` accepts 1..100 and the existing
exclusive user cursor. Each call validates the complete original session and
current factor, reads current actor membership, and applies the exact existing
operation policy with the organization's current policy version. The original
exclusive session observation deadline is rechecked after policy before release.
Missing, inactive, wrong-scope or stale authority denies with no view; dependency
failures stay redacted. Reads do not establish fresh MFA for a protected mutation.
Organization-bound and passkey sessions remain unselected. The pool and borrowed
clock/policy dependencies must outlive concurrent calls; no resources or
goroutines are owned. Existing bearer Service, mutations and active selection
are unchanged, and no new schema or migration is needed.

For the current actor's organization list, supply
`organization.MFAPasswordListOrganizationsRequest` with the original cookie,
exact tenant, correlation ID and a limit of 1–200. Pass a returned cursor
unchanged. The cursor carries no authority: each page rechecks the current
actor, factor, membership and operation policy. No target user can be supplied.

## Optional last authenticated member-write provenance

For **new** direct or mixed Group child commands, use
`NewDirectoryTeamGrantUpdateWithMemberSource(input, source)` instead of the
legacy grant constructor. `DirectoryTeamMemberSource` freezes the exact scope,
nonempty SCIM member resource ID, provider source incarnation (`ProviderVersion`),
mapping version and connection version. Include both `update.Field()` and
`update.MemberSourceField()` in the original command before reservation. The
existing grant field bytes, parent record ID and lifecycle are unchanged; the
second field couples the complete evidence to that exact input and mutation.
Never add it to an already settled command or reconstruct legacy provenance.

The source owner must compare `MatchesMemberSource(source, active)` with the
actual direct edge it authenticated, bind its own original source and edge
fields, and fence that same provider, mapping, connection and member resource
in Apply and final commit. This constructor does not authenticate the detached
claim. Use existing `ApplyDirectoryTeamGrantUpdate` and
`RequireDirectoryTeamGrantUpdate`; mixed role updates use the existing role
Apply/Require methods with the same attributed grant. A mixed role source must
match the complete member source. Missing, changed or unexpected member fields,
or changed provisional provenance, deny the original Work and roll it back.

Install the opt-in `DirectoryTeamMemberMigrationSource` at an unused later
version after `DirectoryTeamGrantMigrationSource`, **before** enabling the new
constructor or `ObserveDirectoryTeamMemberInventory`. It creates an empty side
table and its primary key; the parent foreign key takes a metadata lock bounded
by a two-second lock timeout. It scans, rewrites and backfills no existing data.
The migration has no destructive Down. Reverting callers retains the table and
existing evidence; old constructors, writers and inventory do not access it and
work without it. No grant, role or local membership semantics change.

`ObserveDirectoryTeamMemberInventoryPage` reads larger retained inventories in
group, team and user order, up to 128 parents per statement. Pass the zero
cursor to start and the returned `Next` to continue only when `More` is true.
The cursor belongs to the exact source, generation and mapping. Pages do not
share a snapshot: an empty or final page proves neither absence nor removal
authority. Enforce current authority again in each protected mutation. No new
migration is required beyond the existing member-inventory history.

`ObserveDirectoryTeamMemberInventory` preserves the old bounded snapshot and
`Complete` semantics. Each entry contains unchanged `Parent` facts and a separate
optional `Source`. `Source` is zero unless its stored parent and organization-
member versions exactly equal `Parent.Version` and `Parent.MemberVersion`.
Legacy parents remain unattributed. An older or role-only writer that advances
the parent invalidates previous attribution without knowing about the optional
table. A genuine no-write preserves the same last writer; existing same-state
grant commands advance their parent and therefore invalidate older evidence.
Withdrawals can retain their own last authenticated absent-edge evidence.

This is only the **last authenticated member-edge write at one retained parent
version**. Multiple source members can map to that same parent; a later writer
replaces the earlier evidence. It proves neither a unique source member nor
effective access and cannot authorize broad removal or sibling uniqueness.
Current User mappings, role records and links are never used to guess missing
history. Implicit formatting is redacted and JSON serialization is rejected.

## Retained team attribution for a live directory source

`Repository.ObserveDirectoryTeamInventory` is a trusted internal owner read,
not an HTTP endpoint or caller admission. Supply the exact tenant, organization,
provider, nonempty connection, expected source generation and mapping version.
The primary statement requires an active organization and exact active provider
source without deletion provenance. The connection is only a scope selector:
SSO callers must independently admit and fence their live source and connection.
Install the existing directory-team grant, directory-team role, provider-role
source and provider-source deletion migrations before selecting this read.

Select a limit from 1 through 128. `Complete` is true only when every retained
parent fits; over-budget observations have `Complete == false` and nil `Entries`,
never a partial prefix. An admitted empty scope is complete. Parents are ordered
by group, team and user using the existing source-prefix primary key, including
inactive and old member-incarnation rows. `Active`, `Version` and `MemberVersion`
are raw retained facts, not permission or effective membership. Each admitted
parent optionally carries its exact retained role resource, role ID and original
grant, binding, provider, mapping and connection versions; these are not replaced
with current native or provider values. Zero `RetainedGrantVersion` means the
parent has no retained role record.

The single bounded primary snapshot is uncached and keeps no locks. Missing,
foreign, stale or inactive sources return no observation and `ErrForbidden`;
invalid input returns `ErrInvalidInput`. Implicit formatting redacts identifiers
and JSON serialization is rejected. This observation writes nothing and supplies
no checkpoint, reconciliation decision, absence-based deprovisioning, permission
or finalization authority. Later protected operations recheck their own fences.

## Enterprise first-login membership

`NewProviderJITMembership` binds the original organization observation and
admission limits to the prospective user in the enterprise callback command.
`ApplyProviderJITMembership` requires the identity owner's same-transaction
creation proof, adds an ordinary member only and advances organization policy
once. The SSO owner binds the session to that successor revision. This never
reactivates a removed membership or changes the organization credential epoch.

## Organization-owned credential authority

Applications that only need the concrete primary credential authority can
import `github.com/faustbrian/go-organization/postgres/credentialauthority`
and call `credentialauthority.NewRepository(pool, maximumDuration)`. A caller
with the existing PostgreSQL organization repository can use
`repository.CredentialAuthority()` to borrow the same native owner. Neither
operation grants permission or changes the required schema or Work fences.

Observations are stamped and checked against the system clock by default.
`credentialauthority.NewRepositoryWithClock(pool, maximumDuration, clock)` and
`Config.Clock` on the organization repository take the application clock
instead, so an application whose clock differs from real time accepts its own
observations. Use the same clock as the Service's `Core.Clock`. An
observation is refused when the clock leads database time by more than five
seconds, and the same-Work fences judge every observation by database time,
so a clock that leads and then stops or slows cannot keep an observation valid
more than about 25 seconds after its database read.

The repository-free directory membership constructors,
`NewDirectoryMembershipUpdate`, `NewManagedSCIMMembershipWithdrawal`,
`NewManagedSCIMMembershipDeactivation`,
`NewManagedSCIMMembershipReplaceDeactivation` and
`NewManagedSCIMReconcileMembershipWithdrawal`, preflight the observation with
the system clock. Their apply-time checks use the repository clock and
database time.

Install the optional `CredentialAuthorityMigrationSource` at an unused permanent
version after the existing organization history before selecting credential
authority. It adds `credential_version` to the actual organization row, not a
second authority table. Existing rows and ordinary inserts start at one; trusted
source imports may supply their existing positive epoch. The single invoker row
trigger advances the epoch when entering archived/deleted state, including when
older lifecycle writers omit the new column. Restore and membership/role changes
cannot rewind or advance it. Manual UPDATE epoch changes fail; exhaustion fails
the entire statement rather than wrapping. Default member-only bootstraps and
existing migration checksums remain unchanged.

The transactional ALTER requires an exclusive table lock. Use a bounded migration
context and deployment lock budget; a timeout fails the migration. Reapply through
the normal migration runner, never by changing its ledger. Recovery is
roll-forward because dropping credential revocation would revive old authority.
Schema owners who can disable triggers remain outside this integrity boundary.

`Repository.ObserveCredentialAuthority` accepts the root's trusted query and
returns active owner facts without a creator user. Set `ActorID` only for an
operation requiring that actual active member and current scoped authorization.
No actor means a zero member, not an inferred owner/creator. The returned
`Version` is current aggregate/policy authority; credential consumers bind their
stored owner epoch to `CredentialVersion` and enforce current policy separately.
Missing migration, inactive/absent owner, removed member or unavailable authority
returns no positive observation. Reads are uncached and retain original read
start, verification and expiry, with at most twenty seconds from read start.

Inside an existing identity coordinator invocation, call
`Repository.RequireCredentialAuthority(ctx, work, contributor, observation)`.
The exact current contributor and tenant must match. The fence retains shared
locks on the actual owner and optional member, checks both organization epochs,
member versions/role and scoped authorization, then rechecks original freshness
against the primary clock after lock waits. It owns no transaction/coordinator,
never invokes caller policy and does not grant authentication or permission.
Run caller policy before protected execution and bind its current policy epoch;
do not run policy callbacks under these retained locks. Existing human-only
`Read` and selected-session authority remain separate and unchanged. This
boundary is not API-key issuance, lifecycle orchestration or an HTTP endpoint.

`credentialauthority.Repository.ObserveCredentialEpoch(ctx, tenant, org)`
reads the organization's lifecycle state and credential epoch in any state,
including archived and deleted, which the active-only observation above cannot
see. Archive and deletion advance the epoch and restore never rewinds it, so a
credential issued at an older epoch is unusable for good. A credential owner
uses it to retire such credentials durably after an archive. Inside its own
Work, `RequireCredentialEpoch(ctx, work, contributor, epoch)` holds the row FOR
SHARE and rejects any changed state, version or epoch. Neither call grants
authority or invokes policy; the consumer authorizes its own command before
calling and must not disclose the state or found-versus-forbidden outcome to
its caller. Take the organization fence before locking any credential row of
that organization. Never use the epoch to verify a credential: verification
uses the active-only observation. A hard-deleted organization row reads as
forbidden, never as proof of retirement. Lifecycle states are the exported
`LifecycleActive` and `LifecycleArchived` plus the stored `deleted` state, which
the root package does not export.

## Exact-session active organization selection

Opt in with `ContributorConfig.ActiveOrganization`. Compose the native session
reader with `session/postgres.NewSelectedSessionService`, selecting the same
password profile and this adapter's `Repository` as
`OrganizationPasswordSessionAdmission.Authority`. The ordinary reader does not
accept an organization dimension. Install the session owner's additive
`OrganizationSelectionMigrationSource` at an unused permanent version after the
existing session history; replay preserves populated session and family rows.

`OperationService.SetActiveOrganization` accepts a stable idempotency key, the
exact authenticated session ID and a requested organization, or an empty
organization to clear. The explicit `Service.PrepareActiveOrganization` /
`Execute` form instead retains the original command. `GetActiveOrganization`
returns the current non-secret view without touching activity, authentication,
bearer lifetime or family authority. Sessions belonging to the same user select
independently; no user-global or organization-owned selection is stored.

Only genuine single-factor email/password bearer sessions are selected. Cookie
sessions retain their existing CSRF behavior and ordinary organization APIs,
but cookie, MFA and passkey selection fail closed. No authentication dimension
is removed to make an unsupported profile fit. Required authorization includes
the selected operation's own current policy and the native protected-counter
profile. This finite facade supports exactly the configured `velocity` signal;
the constructor rejects selected policies also requiring status, CAPTCHA or
another provider signal instead of silently skipping them. Unselected factories
retain their existing behavior. Neither selection nor a successful history read
grants membership.

The sole identity coordinator commits the exact session CAS, current target
membership/aggregate/policy fence, protected audit and lifecycle/outbox effect
together. An expired observation, stale CAS, missing required effect or changed
authority cannot produce a successful selection. The original preparation fence
is at most twenty seconds and is not renewed by reads or retries. Member removal,
organization archive, policy-epoch changes and session logout invalidate access;
retained selection bytes do not preserve authority or grant automatic clearing.

After an unknown outcome, retry only the original key or use `RecoverOperation`
with its original binding. A fresh service returns original session/version
history under current exact-session and query policy; it never re-prepares a
selection, restores an old target or reveals credentials. Retain original lookup,
fingerprint, request-key and envelope keys for supported sessions and recovery.
This native profile does not add an HTTP endpoint, Reference integration or a
whole-M22 completion claim.

## Original-key team role assignment and exact-binding revocation

`OperationService.AssignTeamDynamicRole` retains chosen organization, role and
team identities plus exact organization/role/team/binding epochs under one key.
Discover them through `GetDynamicRole` with `TargetTeamID`; its human recovery
target remains the real actor, never the team. The existing role assign/revoke
descriptors, catalog, counters and current manager/session/query owners remain
authoritative. Effective permission requires current compatible org/team
membership; readmission cannot revive an old membership, and deleted team IDs
cannot be reused. A matching old key discloses history, never renews a grant.

`RevokeTeamDynamicRole` naturally repeats one exact team binding without a key
or caller command. Before selecting it, install
`TeamRoleBindingRevokeOperationLookupMigrationSource` after the existing team-role
migration at an unused permanent version. Team-only nullable original selectors
and a scoped partial unique index extend the existing atomic effect without
backfill or a second journal; they cannot alias direct-binding lookup. Its
transactional index build blocks writes and requires an operator maintenance
window with bounded lock/transaction timeouts. Raw explicit writers and keyed
assignment need no optional schema.

Actual current-actor/original-human query authorization precedes historical
classification, and the same native admission is fenced after final binding IO.
No unrelated organization-read grant is needed. Raw legacy recovery retains its
policy; absent bindings/tombstones never establish a successful original receipt,
and unknown outcomes never authorize redispatch. No HTTP/Reference route or
whole-M23 qualification is enabled by this profile.

## Member update with a custom role set

Set `ContributorConfig.MemberRoles` (dynamic roles required) to admit
`OperationService.UpdateMemberRoles` and the direct-Go
`Service.PrepareUpdateMemberRoles`. They are member.update with the complete set
of up to 31 direct custom roles. In the same original command every listed role
must be an active custom role of the organization (locked against concurrent
deletion), every other active direct binding of the member ends, and exactly the
listed roles are bound at the member's epoch. A set-only update (static role
unchanged) keeps the member epoch and advances only `authorization_version`, so
team memberships and provider and directory grants keep granting. A static-role
change starts a new epoch and binds the set there, which ends team, provider and
directory grants as for any static transition. The last owner may change its own
custom roles while remaining owner. An empty set ends every direct custom role.
The set is part of the
original key's intent: a retry with another set conflicts. With
`ReplaceTeams`, the same command also places the member in exactly the listed
existing teams (up to 32) at its epoch, ends its other team memberships, checks
each added team's member limit and advances every changed team's version; it
then also needs the AddTeamMember and RemoveTeamMember decisions. Unknown roles and
stale versions conflict without effects. No migration is added.

## Original-key direct role assignment and exact-binding revocation

`OperationService.AssignDynamicRole` binds one chosen role to one current member
under an original key and exact organization, role, member-admission and binding
epochs. Discover those epochs through the existing `GetDynamicRole` target read;
`CheckPermission` evaluates the real current direct/team grants and deny wins.
`RevokeDynamicRole` naturally repeats only one exact direct revocation, with no
caller command or key. Reassignment and organization readmission cannot revive
an old grant or let an old revoke reach a newer binding. Team role assignment
and revocation remain existing raw APIs.

Before selecting natural revocation, install
`RoleBindingRevokeOperationLookupMigrationSource` after the existing dynamic-role
migration at an unused permanent version. Nullable original selectors and a
scoped partial unique index extend the existing atomic command effect, without
backfill or a second journal. The transactional index build blocks writes; use
a bounded maintenance window and lock/transaction timeouts. Raw explicit writers
and keyed assignments do not require that optional schema.

Matching keys/selectors disclose only original native receipts under current
session, manager, actual role-action and outcome-query policy, without general
organization-read permission. Query authorization precedes historical selector
classification, and the same original admission is fenced after final binding
IO. Raw legacy recovery keeps its original read policy. Unknown outcomes never
authorize replay; retain the original binding for explicit `RecoverOperation`.
This profile adds no HTTP/Reference, team-binding facade or whole-M23 claim.

## Original-key custom-role CRUD and effective permission checks

`NewRepositoryWithProviderRoleProjection` additionally selects an opaque
cache for one configured tenant and organization. Bind its store to the
same deployment, organization and profile, and supply a secret-envelope
service and key reference. Only complete, unpaged direct+provider roles
are projected. Current membership and subject authority still come from
the primary, and the permission service retains its final authority fence.
Install `ProviderRoleSourceProjectionMigrationSource` and the selected
provider owner's source projection. When the organization's epoch trigger is
unavailable or disabled, or a request lacks a deadline within the original
snapshot lifetime, the reader uses current PostgreSQL roles. It does the
same on cache misses, unavailable storage or invalid ciphertext. The cache
does not store decisions or cover team roles, administrative reads or other
scopes.

Lifecycle owners can call `AdvanceProviderRoleProjection` outside their
PostgreSQL transaction to advance this repository's own selected store. The
repository reads the current organization version from the primary and
returns that original observation only after a confirmed advance. It does
not accept a caller-supplied version or store. Fence the observation with
`RequireCredentialAuthority` in the protected transaction; transport
confirmation alone is not acknowledgement or authorization.
If the selected store implements `LifecycleProjectionDigest`,
`ProviderRoleProjectionDigest` returns its immutable deployment scope without
database or cache reads. Lifecycle owners bind that scope to retained proof
so a service using a different projection cannot reuse it.
`WithProviderRoleProjectionFrom` copies that projection onto another
repository without replacing the receiving repository's PostgreSQL pool or
timeouts. Use it when a lifecycle owner binds its own primary but must advance
the same projection as the permission reader.

`OperationService.CreateDynamicRole` and `UpdateDynamicRole` retain one original
key, chosen role identity, exact organization/role epochs and the complete ordered
replacement. Statements are copied before any callback or IO; the existing
immutable native catalog, role limits and deny precedence remain authoritative.
`GetDynamicRole`, `ListDynamicRoles` and `CheckPermission` delegate their actual
native readers/evaluator, including current role-read or member authority and
late session/policy fences. Direct/team assignment and revocation remain the
existing raw APIs, not new facade endpoints.

`DeleteDynamicRole` naturally repeats exact-version terminal retirement without
a key or caller command. It denies retained direct/team bindings and never reuses
the role ID; tombstones count toward the existing role limit. Before selecting
natural deletion, install `DynamicRoleDeleteOperationLookupMigrationSource` after
the existing role migration at an unused permanent version. It adds nullable
selectors and a partial unique index to the existing atomic effect, with no
backfill, second journal or new authority. Its transactional index build blocks
writes and requires an operator maintenance window with bounded lock/transaction
timeouts. Raw explicit role commands do not require this optional lookup schema.

Matching original keys/selectors return only actual original receipts under
current manager/session, actual role-write and outcome-query authority, without
an unrelated organization-read grant. Raw legacy `Service.Recover` retains its
existing read policy. An unknown mapping or execution result never authorizes
automatic reexecution; retain its original binding for `RecoverOperation` when
natural syntax cannot identify an unattached command. No HTTP/Reference route,
assignment facade, conditions, wildcards or whole-M23 qualification is enabled.

Natural role/team deletion and team-member removal authorize the actual original
outcome query before returning history-dependent selector conflicts. They fence
the same original native admission after final terminal/binding IO, without
renewing its validity; withdrawal or expiry during that IO denies disclosure.

## Original-key team rename and natural terminal deletion

`OperationService.UpdateTeam` replaces only a bounded team name at exact
organization/team epochs under one original key. Members see the new name through
the existing current-team reads; rename preserves membership and scoped binding
versions. `GetTeam` delegates the existing manager-only exact read.
`DeleteTeam` naturally repeats terminal deletion without a key or caller command.
It preserves the native retired-ID guard and makes retained bindings ineffective;
an absent live row or tombstone alone is never a successful original receipt.

Enable the existing `Teams.LifecycleVersion: 1` profile after its forward team
lifecycle migration. Before selecting natural deletion, additionally install
`TeamDeleteOperationLookupMigrationSource` at an unused permanent version. Its
nullable selectors and partial unique index extend the existing atomic effect,
not a second journal; legacy effects are not backfilled and raw explicit commands
need no optional lookup schema. Its transactional index build requires a bounded
write-blocking operator window with lock/transaction timeouts.

Matching original rename keys and delete selectors recover only actual original
receipts under current session, manager, actual team-write and outcome-query
authority. These facades, including existing `CreateTeam` recovery, do not require
an unrelated organization-read grant; raw legacy `Service.Recover` retains its
contract. Unknown outcomes never authorize automatic execution. Keep the original
binding for explicit recovery when a natural request cannot identify an unattached
command. No HTTP/Reference feature or dynamic-role profile is enabled here.

## Original team-member admission and exact-binding removal

`OperationService.AddTeamMember` accepts one original key and the exact
organization, team, target organization-admission and retained team-binding
versions. `RemoveTeamMember` naturally repeats that exact binding without a
client key or command. Both use the existing native team transition, current
manager/session authority and atomic organization/team/authorization epochs,
audit and lifecycle effects. `ListMyTeams` and `ListTeamMembers` delegate actual
current primary reads; organization removal/readmission never revives an older
team binding.

The direct team-member operations authorize their actual team-write action and
original-outcome query policy; they do not additionally require organization-read
permission. Session, manager membership and scoped authority are fenced after
policy callbacks, including before classifying a changed natural selector.
Existing raw `Service.Recover` retains its separate organization-read contract.

Before enabling natural removal, install
`TeamMemberOperationLookupMigrationSource` at an unused permanent version after
the organization/team migrations. This optional forward migration adds nullable
correlation to the existing effect record and a bounded partial unique index;
it is not another journal. Its transactional index build blocks writes, so use
a bounded operator maintenance window with lock/transaction timeouts. Legacy
effects remain NULL and cannot establish a natural original; raw explicit team
preparation/execution remains usable without the optional migration.

Matching admission keys and removal selectors return only actual original
receipts under current disclosure authority, including after reconstruction or
fresh signin. Changed intent or a newer binding cannot adopt old success, and
unknown results never authorize automatic execution. Retain the original
binding for `RecoverOperation`; natural syntax cannot identify an unattached
or uncommitted command. This native profile adds no HTTP or Reference feature.

## Original-key team creation

`OperationService.CreateTeam(ctx, organization.CreateTeamOperationRequest,
trustedCanonicalClientIP)` creates one empty team through the existing native
team owner. Select the existing team profile/migration and the operation facade's
existing request-key/preparation migrations. The request supplies the chosen
canonical team ID, exact organization version, bounded name and one opaque key;
it supplies no command ID, actor override or team membership. Current genuine
manager/session, action policy, quotas and atomic team/organization-epoch/audit/
outbox effects remain native. No additional migration or receipt store is added.

Matching key/intent retries, including a reconstructed facade or fresh current
session, classify only the original command under current disclosure authority.
Changed team ID, name or organization version conflicts. Unknown results retain
original correlation and never authorize another execution. Existing
`RecoverOperation` accepts the exact saved self-actor team-create binding; raw
`PrepareCreateTeam`, `Execute` and legacy `Recover` remain unchanged. This native
selection alone enables no HTTP route or Reference feature.

Experimental native PostgreSQL composition for the root module's explicit-
organization membership profile. The existing identity Coordinator exclusively
owns transactions, command IDs, reservations, replay and scoped recovery.

Genuine signup/signin/Reference/HTTP composition tests live in the separate
[consumer test module](consumer/README.md). The native production module does
not depend on Reference or the organization HTTP leaf. Native-only fixtures and
unit/integration tests remain here; the genuine consumers retain their existing
entrypoints and assertions against normal published adapter pins.

## Directory-owned team membership contributions

Install `DirectoryTeamGrantMigrationSource` after the team lifecycle and
organization credential-authority migrations, before selecting a directory
writer. It adds an empty source table without changing existing membership
rows or requiring a backfill. Disabling the new writer leaves source history
intact.

The directory owner resolves a configured source to an existing team and
active organization member. `ObserveDirectoryTeamMembership` returns the
current local grant and the exact named source grant separately, with current
target versions. This trusted primary read is not an authorization decision:
the caller must admit the live provider, connection, generation, mapping and
service account before relying on it.

Bind `NewDirectoryTeamGrantUpdate` to the original SSO child command using
its `RecordID`, version transition and `Field`. Call
`ApplyDirectoryTeamGrantUpdate` inside that command's `ApplyFeature` and
`RequireDirectoryTeamGrantUpdate` during `CheckFeatureCommit`. Propagate
errors so the coordinator rolls back. Distinct admitted commands advance only
that source's epoch; exact retries use the original command receipt. Withdrawal
does not affect another source or any local membership. Directory grants do
not enter default team reads or role permission calculations.

`DirectoryTeamGrantScope.RecordID` derives the same exact, case-sensitive v1
source identity without constructing an update or requiring a current grant.
This permits original-command recovery after withdrawal. The opaque identity
is correlation only, not a receipt or authority; existing update bytes remain
unchanged.

### Explicit directory team roles

Directory team membership alone is not role eligibility. Install
`DirectoryTeamRoleMigrationSource` after the directory team grants and
native team role binding histories before enabling this profile. The new
table starts empty; there is no backfill or implicit promotion. Leave it
installed on a code rollback.

`ObserveDirectoryTeamRoleBinding` reads the current version of one exact
tenant, organization, team and custom-role binding from the primary. The
binding and native role must be active and the native team must still exist
with a nondeleted retained identity. Missing or inactive selections return a
zero version and an error. This bounded, uncached trusted persistence read
does not admit a caller or source, grant a session, or preserve snapshot locks;
do not expose it directly to HTTP. Use the result only to prepare the existing
role update: the original Work still rechecks its exact native selection and
all organization, member, user and source fences before committing.

For reconciliation, `ObserveDirectoryTeamRoleAttribution` separately reports
the current member, requested role and binding versions and the exact retained
source row from one primary snapshot. A zero retained grant version means that
source has no role row; a stale or differently mapped role stays visible. A
current role may have no active binding. The read requires the same migration
and a current organization, member, user and team. It neither proves external
source authority nor changes access; an orchestrator must authorize the read and
recheck the relevant source and generation before exposing a drift result.

To write eligibility, add the field from `NewDirectoryTeamRoleUpdate` to the
existing Group child's command alongside the membership grant field. Use
`MatchesSource` to compare the frozen update with the caller's complete
`DirectoryTeamRoleSource` and grant or withdrawal direction. This comparison
grants no authority and does not replace current source fences. The
orchestrator must observe authoritative directory status before taking the
organization writer lock with `LockDirectoryTeamRoleUpdate`. It then fences
the exact source connection and Group edge before applying the update in the
same Work. Keep the original lock and command for
`RequireDirectoryTeamRoleUpdate`; this rechecks the organization successor
without refreshing source evidence. The SSO owner retains its original
receipt, cursor, audit and outbox. A write does not assign a role or add local
team membership. Withdrawal removes only that source's eligibility.

`WithDirectoryTeamRoles` selects the read profile without changing other
repository options. The callback must use current primary authority to check
each configured Group and member resource, mapping, provider and connection.
Return an error when authority is unavailable, rather than filtering it out
as false: an unknown role could carry a deny. Positive results must come
from reads within this call. A recreated binding, historical membership
grant without role eligibility, or mismatched source version cannot grant
permission. The ordinary organization permission service applies the same
role limits, deny precedence and final organization epoch checks.

## Canonical organization directory import

Install `DirectoryOrganizationImportMigrationSource` before setting
`ContributorConfig.DirectoryImport`. The selector binds one tenant, source,
and service-account authorization scope. Supply a separate admission key
for this composition and the existing protected counter policy for
`identity.organization.directory-import`. Disabled compositions do not
register the operation.

The embedding service must authenticate the source workload independently of
the owner's bearer, validate the source snapshot, and obtain the workload's
primary authority epoch. Pass those trusted values and the exact canonical ID
to `PrepareDirectoryOrganizationImport`, then use `Execute` with that original
preparation. When creating an organization, the human must also have
ordinary creation permission and becomes its initial owner. For an existing
organization, the apparent owner and expected version must still match
current native authority; the source cannot set local status, metadata, or
membership.

Use the existing archive operation before recording a tombstone; a later
local restore does not revive that directory mapping. Keep the original
preparation for retries. `RecoverDirectoryOrganizationImport` checks both
current caller authorities before reading the original receipt. It never
reconstructs success from current local or source data.

## Directory-owned organization membership

Install `DirectoryMembershipMigrationSource` after the native membership and
credential-authority histories, before opting a caller into directory User
reconciliation. No existing row is backfilled or assigned a source. Existing
callers work with either schema; turning off the writer preserves history and
does not silently revoke active memberships.

`ObserveDirectoryMembership` reads the current canonical member and exact
source version. Prepare and bind `NewDirectoryMembershipUpdate` to the
original SSO child using `RecordID`, `Field` and the contribution versions.
Within Apply, acquire the original source's directory status fence, call
`LockDirectoryMembershipUpdate`, then fence the exact connection and User
before passing the returned lock to `ApplyDirectoryMembershipUpdate`. In
the final phase call `RequireDirectoryMembershipEffect`; the source owner
uses `RequireDirectoryMembershipSourceOwner` to validate the same Work's
exact organization successor without changing the original owner deadline.
Propagate any error; recover only through the original command's receipt.

Managed SCIM `UserDelete` with the explicit `RemoveMembership` policy uses
`ObserveManagedSCIMDirectoryMembership` and
`NewManagedSCIMMembershipWithdrawal(input, contributionActive, projectionVersion)`.
This closed profile accepts only the `scim/postgres` contributor contract
`identity.scim.managed` version 1 and `identity.scim.user-delete` operation with
schema `identity.scim.user-delete.managed-v1`, version 1. Bind the returned
`Field` into that original command, with its exact native UserID, service actor
and SCIM ResourceID. The command lifecycle advances the original SCIM projection
generation, not the independent membership contribution version.

Use the same lock, apply, final-effect and source-owner methods above inside
that single delete Work; no second SSO child, schema or successor journal is
needed. Fence directory status first, then take the organization tenant and
organization locks before connection/resource locks or organization SHARE.
The source owner still checks connection, provisioning, mapping and original
projection authority. Final `RequireDirectoryMembershipSourceOwner` admits only
this Work's actual organization successor, preserving the original credential
epoch and deadline. Do not substitute a guessed successor or renew admission.

For standalone managed User Replace with an explicitly supplied `active=false`,
use `NewManagedSCIMMembershipReplaceDeactivation(input, contributionActive,
projectionVersion)` instead. Bind its distinct `Field` to the original native
`identity.scim.user-replace` command, schema
`identity.scim.user-replace.native-v1` version 1, required record and default
subject/version policy, under `scim/postgres` contract `identity.scim` version 1.
Its lifecycle must still advance the original projection version exactly once.
The source owner validates explicit deactivation and updates its projection in
that same Work; omitted `active` or reactivation must not infer a withdrawal or
grant. Use the existing lock/apply/final fences above. Only the exact source is
retired; other sources and local membership remain. Recover the original
command receipt for repeat-effect-free retries. The existing PATCH constructor,
`NewManagedSCIMMembershipDeactivation`, and DELETE commitments are unchanged.
Standalone Replace does not record a managed Bulk organization successor.

To recover the organization-version succession of managed User DELETE children
after a partial Bulk commit or restart, first install
`ManagedSCIMMembershipSuccessorMigrationSource` at its own unused permanent
version after `DirectoryTeamRoleSuccessorMigrationSource`. Apply this forward
constraint expansion before enabling the managed successor writer. It retains
legacy nullable effects and all existing SSO operation profiles, takes a bounded
exclusive metadata lock (`lock_timeout` 2s, `statement_timeout` 5s), and does not
scan or backfill retained history. A lock timeout rolls back the expansion;
retry it before enabling the writer. Disable the writer to roll back code;
retain the schema and recorded evidence rather than dropping history.

Inside the managed DELETE's original Work, call
`RecordDirectoryMembershipSuccessor` after Apply, propagate failure, and retain
the existing final-effect/source-owner fences. Recording requires the exact
registered managed participant, command, source-bound effect and live Work.
It stores the SCIM projection lifecycle separately from the original
organization version transition in the existing command effect; contribution
versions are not the SCIM lifecycle. PATCH deactivation uses the optional
expansion described below, not the DELETE-only constructor.

Authenticate each original committed DELETE receipt through kernel recovery,
then construct `NewManagedSCIMDirectoryCommittedChild(source, receipt)`. The
record is the literal SCIM ResourceID, not the SSO-derived source record ID.
Pass the original owner observation, a current active owner observation, and
the ordered managed DELETE children to
`RecoverManagedSCIMDirectorySuccessorChain`. The single bounded read requires
1..1000 exact retained effects with one tenant, organization, provider,
connection, service actor and parent correlation. The first effect must start
at the original organization version; every effect retains or advances it once,
and the final effect must end at the current active owner/version. Different
Users and ordinary Group work may interleave, but missing authority-changing
effects or unrelated advances deny continuation. Returned evidence changes only
the original Version: timestamps and credential version never renew. The
consumer still owns the original admitted graph, prefix selection, authenticated
receipt recovery and the next Work's exact authority fence. This proof reader
does not write membership or grant fresh terminal-disclosure authority; authorize
and compare current facts separately when disclosing a terminal result.

For effect-bearing managed User Replace children, install
`ManagedSCIMMembershipReplaceSuccessorMigrationSource` after the managed DELETE
successor history and before enabling the Replace writer. This optional forward
expansion preserves existing rows, uses the same bounded metadata lock, and
leaves the widened check in place if the writer is disabled. A Replace child
records only its actual original withdrawal effect, with its advancing SCIM
projection version. After kernel recovery, use
`NewManagedSCIMDirectoryCommittedReplaceChild(source, receipt)` in the same
ordered chain. The existing constructor accepts only DELETE. No change advances
the original admission deadline.

For effect-bearing managed User PATCH deactivation children, install
`ManagedSCIMMembershipPatchSuccessorMigrationSource` at an unused permanent
version after the DELETE and Replace successor expansions, before enabling the
PATCH writer. This optional forward expansion uses the same bounded metadata
lock, does not scan or backfill history, and preserves all existing records and
writer profiles. Disable recording to roll back code; retain the expansion and
recorded effects. No default migration or standalone behavior changes.

Use the existing `NewManagedSCIMMembershipDeactivation` update and its exact
registered native PATCH operation in the child's original Work. After applying
the withdrawal, call `RecordDirectoryMembershipSuccessor`, propagate failure,
and retain all final fences. After authenticating that committed kernel receipt,
construct `NewManagedSCIMDirectoryCommittedPatchChild(source, receipt)` and use
the same ordered recovery chain. This constructor accepts only an advancing
native PATCH receipt; recovery additionally requires its exact retained
source-bound withdrawal effect. Ordinary PATCH work without that effect and
unchanged PATCH cannot supply a successor. The DELETE and Replace constructors
remain operation-specific. Original credentials, timestamps and deadlines never
renew, including when another active source preserves the membership and
organization version.

Exact current-incarnation absence and a retained inactive contribution produce
nonzero provisional effects but no membership mutation. They are checked under
the retained organization locks and again before commit, so a matching grant
appearing after preparation denies stale input. Another resource, local member
or replaced incarnation is not adopted or removed; this does not claim that an
older source never existed. Only an active exact source is retired. Removing
the last live source of the current ordinary directory-owned member advances
that member's scoped authority, without changing global identity status.

For read-only reconciliation, `ObserveDirectoryMembershipAttribution` also
returns the current organization and credential versions. It distinguishes
an active local member with no current source grant from an active member
backed by a different directory source. It ignores other membership
incarnations. The observation grants no authority and changes no records.

`DirectoryMembershipSource.RecordID` derives the same exact-source child
identity without a current contribution or a new update. Original-command
recovery can therefore identify its child after the last-source withdrawal.
The ID is neither authority nor proof of a committed command; the caller still
owns recovery authorization and original-receipt verification. Its existing
case-sensitive digest format is unchanged, with no new schema or journal.

For a batch that carries organization authority between User children, install
`DirectoryMembershipSuccessorMigrationSource` before opting into
`RecordDirectoryMembershipSuccessor`. Call it inside the original Work after
Apply, propagate its error, and retain the ordinary final checks. The migration
adds nullable metadata to existing command effects under a bounded lock; old
writers remain compatible, and historical rows are not backfilled. Disabling
the opt-in leaves committed evidence intact.

After authorized kernel receipt recovery, `RecoverDirectoryMembershipSuccessor`
matches the original command binding and contribution transition, then copies
only the recorded organization version to the supplied owner observation. A
contribution-only change preserves the same version, and all original times
and the credential version stay unchanged. A superseded or inactive owner
cannot supply a successor; the caller still fences that version inside the
next Work. This is domain-effect evidence, not a receipt or audit query.

For a restarted mixed directory batch, `ValidateDirectoryMembershipSuccessorChain`
checks the independently authorized User receipts from the exact original
committed prefix. It looks up their retained effects in one bounded read and
requires a contiguous organization version chain ending at the current active
owner observed by the new invocation. SSO still owns prefix selection, child
ordering and checkpoint custody, including interleaved Group effects. This
method neither returns nor renews authority; the next Work still fences it.

To continue after an effective directory role change, also install
`DirectoryTeamRoleSuccessorMigrationSource` before enabling the mixed writer.
It expands the existing command-effect check under a bounded lock and does
not backfill legacy roles. Record the role effect with
`RecordDirectoryTeamRoleSuccessor` while the original Work is live. After
independent receipt authentication, recover only the original version change
with `RecoverDirectoryTeamRoleSuccessor`. For restart, pass all retained User
and role transitions to `ValidateDirectorySourceSuccessorChain` in the
original order; never use the returned comparison to renew source authority.
Ordinary Group, legacy role, and User-only profiles remain unchanged.

An admitted first source creates an ordinary Member. An additional source
may contribute to that exact directory-created member version. A local,
previously removed, or locally changed membership cannot be claimed as a
directory grant. Removing one source preserves other live sources at that
version. Removing the last advances scoped authorization and removes the
canonical membership; it does not suspend, unblock, or delete the identity.
Source and recovery policy are still owned by the caller. These Work methods
are not standalone SCIM operations or public HTTP handlers.

## Advisory slug availability

`Service.SlugAvailable(ctx, organization.SlugAvailableRequest)` authenticates the
current verified session and explicit `identity.organization.slug-available`
policy on the tenant-local `organization.slug` candidate. Membership and
management authority are not required. The result contains only `Available`,
never organization metadata or an ID. Policy, primary occupancy, current session
and original freshness are rechecked; failures disclose no availability.
`OperationService.SlugAvailable` delegates this same read to its existing source
service without request-key admission or organization/command allocation.

`Repository.ReadOrganizationSlug` implements the root's optional trusted storage
projection using the existing primary `UNIQUE(tenant_id,slug)` occupancy rule.
Archived rows remain occupied; rows in another tenant do not collide. No new
migration, cache, reservation or transaction owner is added. A true result is
advisory only: competing creates or updates may take the slug, and their native
uniqueness checks remain authoritative. No HTTP route is enabled by this API.

## Explicit transactional index migrations

`OperationLookupTransactionalMigrationSource` and
`InvitationRecipientIndexTransactionalMigrationSource` provide the same exact
native indexes as their existing concurrent sources, but use a transaction and
distinct `_transactional` migration names/checksums. Select one variant at the
allocated permanent version before installation. Do not replace installed
concurrent history or install both variants; index names are deliberately shared.
Existing concurrent source definitions and checksums remain unchanged.

Use these opt-in variants when the migration owner requires atomic transactional
commands. Unlike `CREATE INDEX CONCURRENTLY`, a transactional index build blocks
writes to its table until the transaction finishes. Operators must explicitly
schedule a bounded maintenance window and configure transaction/lock timeouts;
do not select these builds automatically during runtime DML. Both variants are
forward-only and perform no IO when loaded. Their migration transaction and
outcome/recovery remain the migration owner's responsibility.

## Once-only neutral invitation acceptance

For transports with before-handler middleware, use
`InvitationService.PrepareAcceptance(ctx, request, trustedCanonicalClientIP)` in
pre-handler admission. Its `organization.PreparedInvitationAcceptance` handle
retains the exact genuine native preparation. `Admission()` reads authenticated
original rate facts without IO; apply the transport rate gate before middleware,
then call only `Execute(ctx)` after all later gates permit it. Discard the handle
on denial: it starts no detached work, owns no resource to close and cannot
reserve/consume/execute by itself. The handle is opaque, redacted,
non-serializable and serial-use; copies/aliases must not execute concurrently.
Execution reuses original observation/session/expiry and native final fences,
never rebuilding preparation. It is not durable recovery custody.

`InvitationService.Accept(ctx, organization.InvitationAcceptRequest,
trustedCanonicalClientIP, organization.InvitationAcceptAdmitter)` retains the
caller's original command ID and exact organization/invitation versions. There
is no initiating key, new command allocation or automatic replay/recovery. The
existing native `PrepareAccept` authenticates the genuine intended recipient,
current session and exact original retained proof. The synchronous callback runs
outside SQL before executing **that same preparation**, with its safe binding,
owning organization and authenticated original capability ID and signed
`ExpiresAt-IssuedAt` lifetime. Current lifetime configuration cannot renew those
facts. Use them for an additional transport rate gate; returning nil never
replaces native current authority, expiry or atomic one-use fences.
This compatible callback convenience method delegates to the same two-phase
preparation and execution; it is not a replacement for pre-handler admission in
transports whose middleware must run only after rate admission.

The callback must honor the bounded context and must not detach work. Nil gates,
errors, panic and cancellation deny execution; returned errors retain their
identity for transport classification. Proof remains private, and a denied
pre-execution gate cannot consume it or create a native command. Save the full
admission binding and organization before first execution if explicit recovery
is needed after response loss. `RecoverAccept(ctx,
organization.InvitationAcceptRecoveryRequest)` delegates exact original history
to the existing recovery owner with current authentication, including rollback
for an unjoined recipient. It does not prepare, execute, infer success from
membership, renew expiry or redeliver proof. Bare-ID recovery after losing the
entire binding is not promised; this adds no HTTP recovery route. Inspect
`Receipt.Outcome` even when an error is returned. Existing explicit
`PrepareAccept`/`Execute`/`Recover` APIs and installed migrations are unchanged.

## Optional original-key invitation send

`NewInvitationOperationService` borrows an existing genuine native
`InvitationService`. Its `Send(ctx, organization.InvitationSendOperationRequest,
trustedCanonicalClientIP)` allocates command/invitation IDs through the existing
immutable request-key owner and then uses the existing invitation engine. The
request selects an exact organization/version and existing verified recipient
user/identifier, never an address or caller role. Member role, original expiry
and delivery configuration are frozen. Existing explicit `PrepareSend` and
one-use `PrepareAccept` APIs remain unchanged; this adds no HTTP route.

Supply `InvitationOperationServiceConfig` with an explicit current request-key
policy admitting `identity.organization.invitation-send` on the exact
`identity.request-admission` route/resource, a fixed namespace/lookup key,
`ConfigurationID`, closed `OperationCustodyConfig` and bounded concurrency-safe
canonical `NewInvitationID`. The source's native query/admission, owner, session,
verified recipient and protected-risk policies still apply independently. Change
the configuration identity for material changes to borrowed policy, signing,
verification or canonical-ID collaborators; retain the original profile and all
referenced envelope/fingerprint/request keys for recovery. Scalar send settings,
including expiry, recipient/version and delivery policy, are also authenticated
and bound to initiating intent. Correlation changes do not rewrite the original.

Install the kernel's `RequestKeyMigrationSource`,
`RequestKeyPreparationMigrationSource` and later optional
`RequestKeyExpiryMigrationSource` before selecting this facade, preserving the
installed history/checksums and using an unused successor version. The expiry
upgrade alters the existing global command-ID claim and installs irreversible
fence triggers; it is not a second outcome store. Its table lock/check validation
can scan existing claims: use the migration owner's bounded deployment window
and roll forward on failure. Do not enable the API before that migration. The
native invitation/capability/delivery and other selected owner migrations remain
required as described below.

Only the invocation retaining the acknowledged winning mapping and its genuine
private original session preparation can execute. Concurrent missing-key callers
may prepare discarded code-free candidates; they cannot charge risk, sign, queue
delivery or mutate domain state during mapping. Authenticated encrypted custody
retains complete original native feature fields, verified recipient and the
earliest original session/invitation deadline, but no raw bearer, client key or
invitation proof. Input plaintext is bounded to64KiB and never truncated. Matching
keys/restarts only recover original metadata, under current genuine session,
owner/membership and exact verified-recipient checks before and after disclosure
callbacks. They never rebuild preparation, renew expiry or redeliver proof.

Inspect `Receipt.Outcome`, including when an error is returned. A committed or
aborted journal remains under the existing sole recovery owner. An original
mapping with no claim remains **Unknown** before its immutable deadline. After
primary-database expiry, the kernel may atomically install its exact irreversible
global-ID refusal and return metadata-only **NotCommitted**. A competing existing
claim is never retired or relabeled. Lost COMMIT acknowledgement remains Unknown
until exact reconciliation. Neither outcome permits that ID/key to execute again;
no automatic replacement key is allocated. Ordinary public `InvitationService`
recovery still requires its genuine journal origin and cannot disclose this
mapping-only refusal. This exception does not change other operation profiles'
mapping-only Unknown contract.

## Optional direct organization operations

`NewOperationService` borrows an existing genuine native `Service`; it directly
implements transport-neutral `CreateOperationRequest`, `UpdateOperationRequest`,
`AddMemberOperationRequest`, `UpdateMemberOperationRequest`,
`RemoveMemberOperationRequest`, `LifecycleOperationRequest`, `ReadRequest` and
`OperationRecoveryRequest` signatures. No application store, coordinator,
`UnitOfWork` adapter or HTTP dependency is needed. Existing `Prepare*` APIs are
unchanged. The facade selects create/update/get/member-list/add/role-update/
remove and explicitly configured archive/restore, not invitations, ownership
transfer, teams, browser cookies or active organization selection.

`Archive` and `Restore` require the same installed lifecycle migration and
matching native password action-primary sources as `PrepareArchive` and
`PrepareRestore`. Supply the exact organization version, bounded reason and
genuine action-bound proof in `LifecycleOperationRequest`. The initiating key
binds the complete public proof projection and lifecycle policy as well as the
mutation input. The original invocation executes the exact native prepared
command, preserving signed proof custody and original admission/rate facts.
Neither proof nor bearer is persisted by the request-key mapping. A matching
retry or `RecoverOperation` returns only original metadata after checking the
current session, owner, scoped authority and disclosure policy; it never renews
or consumes proof authority. A mapping whose command outcome is absent remains
Unknown. Fresh restore needs a distinct restore-bound proof and revives only
surviving rights, never cancelled invitations or other terminal child authority.

Before selecting it, install the identity coordinator's
`RequestKeyMigrationSource` and `RequestKeyPreparationMigrationSource` and the
later `OperationLookupMigrationSource`. Allocate an unused later organization
migration version, append it to the **same installed runner namespace/history**
and use `go-migrations/v3.Runner`. The removal index uses
`TransactionModeNone` with `CREATE UNIQUE INDEX CONCURRENTLY`; wrapping it in
an application transaction is invalid. The additive partial index covers only
committed removal history `(tenant_id, organization_id, before_version)`.
Existing aggregate epoch serialization guarantees that uniqueness. Existing
writer schemas and migration checksums do not change; unrelated effects add no
index entries. A failed/interrupted concurrent build requires inspecting and
reconciling the exact invalid index before retrying the migration; there is no
destructive automatic rollback or table rewrite.

Supply current matching coordinator query/admission and request-key policies,
immutable request namespace/lookup key, retained fingerprint keys, a fixed
`ConfigurationID`, closed `OperationCustodyConfig`, and a bounded concurrent-safe
canonical organization-ID callback. Change the configuration identity when the
selected policy/configuration materially changes; old input must not silently
enroll in a new profile. Retain envelope, request-lookup and fingerprint keys for
as long as original mappings need recovery. All dependencies remain borrowed;
the facade starts no goroutines and owns no pool shutdown.
This selected profile uses native default audit limits and the lifecycle
owner's fixed default schema; private custom limits hidden in a source registry
are not inherited. Its per-invocation registry binds the exact isolated native
participant rather than an application callback or wrapper identity.

Create/update/add/role-update each require the **single original client key**.
The existing kernel
atomically admits its scoped mapping and native encrypted safe original binding.
Only the live winning preparation may proceed through actual native protected
risk admission and execution. Concurrent candidates may allocate discarded IDs;
matching retries/restarts never allocate again, reconstruct bearer authority,
renew deadlines or execute a new command. Ciphertext retains no raw bearer,
client key or submitted body. Current recovery uses the real session,
membership, authorization and journal owners again.

`Update(ctx, UpdateOperationRequest, trustedCanonicalClientIP)` replaces only
the bounded name/slug at the exact expected organization version. Select
`identity.organization.update` in the actual request-admission/query policy;
native current owner/administrator, action, session, scoped authority and
privileged risk checks still apply independently. No additional migration is
needed for Update. A successful transition advances the organization epoch
once, not membership or global authority. Stale versions, identical replacements
and tenant slug conflicts retain the existing metadata owner's conflict rules.
The intent binds organization, version, name, slug and configuration. Changing
any of them under the same original key conflicts; changing only correlation
does not rewrite the original command. Matching retry and `RecoverOperation`
recheck current disclosure authority without preparing against newer metadata,
renewing authority or converting a mapping-only unknown result into execution.
This additive native method does not enable an HTTP route.

`UpdateMember(ctx, UpdateMemberOperationRequest, trustedCanonicalClientIP)`
replaces one active member's static role at exact positive organization and
member versions. Select `identity.organization.member.update` on the exact
`identity.request-admission` resource in the actual request-key policy. Existing
`PrepareUpdateMember`/`Execute` own current owner/administrator admission, owner
transitions, scoped target authority, protected risk, audit, lifecycle and
last-owner serialization; this facade adds no role or replay engine. The intent
binds organization, target, role, both versions and configuration. Matching keys
recover only their original metadata, even after later role/version changes.
Exact self-demotion history requires current active membership/session and
disclosure policy, not a renewed manager role; removal or withdrawn scoped
authority denies disclosure. Historical success never restores privileges.
Stale/no-op requests retain native conflict rules, and mapping-only absence
remains Unknown without an expiry or replacement-execution grant. No additional
migration, ownership-transfer proof/MFA profile or HTTP route is introduced.

Remove is **not keyed**. Pass exact expected organization/member versions and
no client command ID. A repeat probes the owned removal effect for the same
actor/target/epoch, checks the native tombstone, discovers the actual original
kernel binding and recovers its real receipt under current authority. An absent
member, fabricated receipt, different actor or later re-admission cannot provide
success. Native last-owner protection remains mandatory.

Inspect `Receipt.Outcome` even when the returned error is nonnil. An unknown
outcome retains original correlation and must not be resubmitted. A definitive
rollback keeps its original `NotCommitted` failure after a dependency recovers.
Safe binding metadata is correlation only, never a disclosure or mutation
capability. The exact registered native decoder authenticates its retained
mapping for the kernel's explicit `RecoverPreparedFeatureCommand` path. A real
mapping with no journal/claim remains **Unknown** with original correlation:
the original invocation could still create its journal, so absence is never
`NotCommitted` or a fresh execution grant. Ordinary generic recovery retains
its uniform absent/denied privacy. Missing/foreign/corrupt mappings disclose no
new receipt; recovery never reconstructs authority or executes the command.

The transport must supply the trusted canonical full client address and enforce
its selected HTTP rate policy. Native protected risk limits are separate and
remain inside the existing durable owner.

## Optional native archive/restore

See the [lifecycle contract](../docs/lifecycle.md). Install
`LifecycleMigrationSource` after all installed organization migrations (including
the complete invitation-resend chain when selected), then supply identical
`LifecycleConfig` and real matching `ArchivePrimary`/`RestorePrimary` sources.
`GetLifecycle` provides owner-only current active/archived version discovery;
`PrepareArchive`/`PrepareRestore` use ordinary `Execute` and original recovery.
Current owner, session, signed action proof and actual MFA authority are fenced
through commit. Local archive cancellation, policy state and protected effects
are atomic; no external cascade completion or hard deletion is claimed.

## Direct custom roles

Install `DynamicRoleMigrationSource` after the base organization migration, then
select identical nonzero `DynamicRoles` in core and contributor configuration.
See [the public role/permission contract](../docs/dynamic-roles.md) for the
finite catalog, exact-resource statements and version fences. Optional team
inheritance requires `TeamRoleBindingMigrationSource` after dynamic roles and
terminal team lifecycle, then identical `DynamicRoles.TeamBindingsVersion: 1`
and `Teams.LifecycleVersion: 1` on core/contributor. Do not mix direct-only
evaluators with the opted-in deployment: they cannot enforce team denies.
The risk supplier must classify `identity.organization.role.assign`
and `.revoke` as privileged; missing classifications fail closed, not bypass
protected counters. Existing role create/update/delete classifications also apply.

Use `PrepareCreateDynamicRole`, `PrepareUpdateDynamicRole`,
`PrepareDeleteDynamicRole`, `PrepareAssignDynamicRole` or
`PrepareRevokeDynamicRole`, then `Execute` the returned exact preparation.
`GetDynamicRole`, `ListDynamicRoles` and `CheckPermission` perform current primary
reads without positive caches. Deletion retires the role and all effective
bindings without per-member fan-out; no reassignment is selected. Role identity
tombstones count toward the configured per-organization limit.

For a fresh client, `GetDynamicRole` with `TargetUserID` supplies the exact target
membership and absent/live/tombstone binding versions needed by revoke or assign.
The returned stored `RoleBinding.Active` flag is not permission: target membership
must still be active at the recorded admission version. A terminal `Execute`
replay applies the same current manager/session checks as explicit `Recover`.

The existing coordinator commits each role/binding change, organization policy
epoch, protected audit and lifecycle event atomically. Binding changes also
advance the target's existing organization-scoped authorization authority.
`Recovery`/`Recover` retain the original outcome, never replay a grant, and
require the original actor's current owner/administrator authority and session.

### Provider-owned custom roles

Apply `ProviderRoleGrantMigrationSource` after the custom-role history and before
selecting `NewRepositoryWithProviderRoleGrants`. It adds empty tables; older
readers and writers can continue to use their existing direct and team rows.
Use this profile only where the durable federation owner maintains provider
source generation and mapping alongside provider changes. A missing migration
or more than 128 retained provider snapshots for a member fails closed. If the
new profile is rolled back, retain the tables and do not route selected grants
through a direct-only evaluator that could ignore provider denies.

The federation owner installs `ProviderRoleSourceProjectionMigrationSource`
after the grant tables and maintains source eligibility in its own durable
lifecycle transaction. It cannot restore an older generation. The selected
sign-in contributor binds `ProviderRoleGrantUpdate.Field` to the original
command and calls `ApplyProviderRoleGrantUpdate` inside that command's current
Work. The update replaces only that provider's grant set for the verified
linked member; an explicit empty set withdraws it. It does not authorize
session issuance or create memberships, role definitions, or provider links.
Use `PrepareProviderRoleGrantUpdate` before preparing a new session to bind its
expected organization policy revision. Apply rechecks that prediction inside
the original Work without refreshing the member observation. Effective binding
changes advance both the organization revision and member authorization; a
retained identical grant keeps them unchanged. Retiring a source with retained
grants advances policy at commit. If another organization writer holds the
required lock, the attempted retirement fails atomically instead of waiting.

### Retained role-link retirement after enterprise-provider deletion

`HasSSOProviderDeletion` checks the existing committed tombstone for an exact
tenant, organization, and provider after the deletion migration. Use a fresh
lookup for a downstream denial check. False includes absent and ordinarily
disabled sources and is not authorization; errors must not permit access.
Mutating consumers capture organization authority before the lookup and
require that same observation inside their Work, so an in-flight deletion
cannot be missed by refreshing the organization epoch after the lookup.

`ProviderRoleSourceDeletionMigrationSource` establishes immediate denial, not
link cleanup. After that history, opt into
`SSOProviderDeletionRoleRetirementMigrationSource` at three unused increasing
versions. Commit its bounded-lock nullable-marker/checkpoint expansion first,
commit constraint validation separately, then build its provider-leading
`(tenant_id, organization_id, provider_id, user_id)` inventory index concurrently
outside a transaction. Reconcile an interrupted invalid index before enabling
the API; runtime retirement fails closed without a valid index. No historical
grant backfill or rewrite is performed. Rollback is application-only: retain
the marker, guards, source tombstone and checkpoint.

The SSO owner registers `SSOProviderDeletionRoleRetirementOperation` and
`SSOProviderDeletionRoleRetirementDescriptor`. It authenticates the actual human
operator, checks current deletion permission and the exact admitted provider
cascade/generation, then binds `SSOProviderDeletionRoleRetirementScope.Fields()`
and `scope.Transition()` into its native command. Supply the deletion source's
exact successor generation and mapping version, not a generation inferred from
an old grant. Revision zero starts the organization-owned cursor. The owner
must repeat its current provider/cascade/hold/policy fences at commit; a scope
value and organization observation are not authentication or policy admission.

Inside that same borrowed command Work, call `RetireSSOProviderRoleLinks` with
the original current actual-member organization observation, after native
identity/session locks. The adapter rechecks that observation, locks the exact
permanently inactive source and checkpoint, and retires at most 64 next ordered
links, including empty-role links. It retains every original grant field and
adds only the irreversible cascade marker. The marker and checkpoint revision
commit together; any error must abort the Work. A full page is not exhaustion:
resume with the returned revision, allowing an empty final batch. A stale
revision conflicts. Recover an unknown command through its original coordinator
before starting another batch; do not treat a conflict as noncommit.

Active-source grant writers retain their existing API and replacement semantics.
Deleted sources cannot add, move, erase or reattach links. Their historical role
sets and the existing 128-retained-snapshot reader/writer bound remain intact.
The admission recheck takes its source lock in a deferred constraint trigger,
after the native SSO provider fence, to retain provider-before-source ordering.
A legal hold permits this non-erasing retirement but never hard deletion.
Local roles, memberships, other provider/tenant/organization links and independent
organization domain claims are unchanged. Exhaustion does not sign or close the
organization lifecycle consumer, touch caches, or terminalize the provider.

#### Optional immutable command-batch evidence

Apply and commit `SSOProviderDeletionRoleRetirementReceiptMigrationSource` at
one later unused version before enabling `RetireSSOProviderRoleLinksWithReceipt`.
This bounded-lock expansion creates a new empty proof table and its append-only
guards; it scans or rewrites no existing links. It takes no new table lock on
the populated grant inventory. There is no backfill or destructive down step;
application rollback retains the proof table. Old callers and their feature
output are unchanged and do not fabricate receipts for earlier batches.

The new entry point accepts the same arguments and returns the same
`SSOProviderDeletionRoleRetirementResult`. Only the exact original owner's
`ApplyFeature` invocation can use it. It calls the existing retirement adapter
and appends `SSOProviderDeletionRoleRetirementReceipt` in that same borrowed
Work: exact command ID, original tenant/organization/provider/cascade and
generation/mapping scope, original expected revision, resulting revision,
bounded retired count and exhaustion. The caller must abort on every error.
The marker, CAS and immutable proof commit or roll back together; no command
journal, transaction owner or alternative retry engine is introduced.

After separately authorizing disclosure, a trusted SSO caller may use
`ObserveSSOProviderRoleRetirementReceipt(ctx, commandID, originalScope)` to read
the exact original batch, even after later batches. Missing and foreign scope
return `found=false`; neither proves noncommit. Values are owned copies, not
capabilities. `ObserveSSOProviderRoleRetirementCheckpoint(ctx, originalScope)`
returns current `Revision` and `Exhausted` separately; the supplied
`ExpectedRevision` does not filter that current observation or renew authority.
Separate observations need not be from one snapshot and do not grant admission.

`ObserveSSOProviderRoleRetirementTerminalReceipt(ctx, scope)` selects the current
exhausted batch server-side by the existing unique source/revision key. Use
`scope.ExpectedRevision=0` as the lookup selector; the returned receipt keeps
the terminal command's actual original revision. Both current checkpoint and
exact receipt must be exhausted. In the registered SSO organization-acknowledgement
command's borrowed Work, use `ObserveSSOProviderRoleRetirementTerminalReceiptInWork`
with its original owner/command; it binds the exact acknowledgement operation,
tenant/cascade and every `scope.Fields()` lookup value. Operators need not
supply or guess a terminal command ID. Neither read signs an acknowledgement.

In its original coordinator's `RecoverParticipant` callback the registered
owner may call `RecoverSSOProviderRoleRetirementReceipt(ctx, recoveryWork,
owner, originalScope)`. Exact positive evidence proves the participant effect
even after progress advances. Missing proof establishes absence only with the
exact permanent source tombstone and an unchanged/unstarted checkpoint.
Advanced or foreign checkpoint evidence without the original receipt stays
`RecoveryUnknown`, including effects written through the old entry point.
Returned or foreign `RecoveryWork` handles deny. The existing coordinator alone
combines this evidence with its other participants.

An exhausted checkpoint, particularly one written before proof installation,
is not sufficient terminal receipt evidence. Only a positive exact-command
receipt can contribute to a separately authenticated/signed organization
consumer acknowledgement; these APIs neither sign it nor close the cascade.

### Retire an exact directory team source during provider deletion

After installing the directory team grant and permanent provider-source
deletion histories, the native SSO deletion owner can retire one exact source
with `RetireSSOProviderDirectoryTeamGrant`. Use the contribution's
`DirectoryTeamGrantScope.RecordID()` as the event subject and carry the admitted
cascade, source and expected versions in the command fields. Retiring one
source makes its linked role ineligible without deleting retained role history
or changing independent team memberships and roles.

Use the final work check before commit and recover an ambiguous result from
the original native command. This API does not scan the provider or acknowledge
the SCIM organization consumer.

Use `RetireSSOProviderDirectoryMembershipGrant` for an exact membership
contribution that can be retired without changing current membership. Supply
the original provider deletion scope and contribution incarnation. For a
current ordinary member, also bind the exact surviving contribution from a
distinct active provider. The adapter checks the survivor inside native Work
and preserves the existing membership, session authority and organization
epochs. If the deleted provider was the sole current source, this operation
does not remove membership or infer a deprovision policy. Run its final
retirement check in the same Work and use original-command recovery after an
ambiguous result.

Use `RetireSSOProviderDirectoryMembershipSource` if the retained managed SCIM
policy permits withdrawal and another current contribution must remain. The
original SSO Work checks the policy and verifies the remaining contribution
under the organization writer lock. Use the corresponding retirement check
again in final Work. This retires only the selected grant, keeps membership
and scoped epochs unchanged, and never treats a same-provider peer as
independent authority. The existing last-source operation owns access removal.

For the last active contribution to an ordinary member's current incarnation,
use `RemoveSSOProviderDirectoryMembership` instead. The original registered
SSO contributor must authenticate the operator and check its live deletion
authority and the retained managed SCIM removal policy inside the same Work.
This retires the exact grant, removes the selected membership, and advances
its scoped authorization and organization versions atomically. The global
user and other memberships are unchanged. Another active contribution, even
from a different connection of the deleted provider, prevents this operation.
Use `RequireSSOProviderDirectoryMembershipRemoval` in the original final
check and propagate every error. Recovery stays with the original command;
this scoped effect does not acknowledge provider-wide cleanup.

For provider-wide work, install `SSOProviderDirectoryInventoryMigrationSource`
after the directory membership, team-grant and provider-source deletion
histories. Its two deferred write guards reject additions, rewrites and deletes
after the exact permanent source deletion, but allow an unchanged contribution
to become inactive with its next version. The concurrent partial indexes keep
ordered reads off retired history. There is no backfill. Install all four steps
before enabling `ObserveSSOProviderDirectoryInventory`; reconcile an invalid
index left by an interrupted concurrent build before proceeding.

The observer returns at most 64 active exact grants, teams first, with a
lookahead indicating more work. It is an internal preparation read for the
currently authorized SSO owner. A retired grant is omitted on the next read;
its historical row stays intact. An empty list is not a deletion receipt and
cannot substitute for protected exhaustion inside the original command.

In the registered SSO directory-settlement command, call
`RequireSSOProviderDirectoryInventoryExhausted` in Apply and final commit.
Call after the identity and session checks but before taking an organization
read lock or a provider lock. It takes the organization writer lock, checks
that both deferred guards and partial indexes are installed, and confirms
that neither exact active contribution list has any remaining grants.
The original operator observation must remain valid. The check cannot sign,
store or apply an acknowledgement on its own.

## Domain reservation custody

Apply `DomainClaimMigrationSource` after `MigrationSource`, then select identical
nonzero `Domains` in core and contributor configuration. Its `MaximumClaims`
bounds all retained claims per organization, including withdrawal tombstones.
The risk supplier must classify `identity.organization.domain.reserve` and
`identity.organization.domain.withdraw` as privileged mutations; an older
supplier denies those operations rather than silently bypassing counters.

`PrepareReserveDomain`, `GetDomainClaim` and `PrepareWithdrawDomain` provide the
[reservation-only public profile](../docs/domain-claims.md). PostgreSQL's global
partial unique index arbitrates requested canonical domains across tenants.
The same coordinator commits claim custody, organization epoch, participant
binding, protected audit and lifecycle outbox together. Replay and `Recover`
use the original command identity; reconstruction needs only the safe `Recovery`
metadata and fresh current owner/administrator authentication. Neither a
reservation nor a historical committed receipt is domain ownership evidence.

### Trusted current domain-proof resolution

After installing the [domain-evidence profile](../docs/domain-evidence.md),
trusted native composition may call
`Repository.ResolveDomainProof(ctx, tenantID, canonicalDomain)` to resolve the
current organization-owned `organization.DomainProof`. Supply the exact canonical
domain; this method does not normalize input or accept an email suffix. It uses
the existing global requested-claim uniqueness index and exact scoped proof
history, without a new migration, cache, route table or competing proof authority.

Only a requested, unretired claim in the supplied tenant and an active
organization can yield its latest unrevoked proof with matching canonical domain
and claim version and an exclusive expiry checked against primary database time.
Missing, foreign, withdrawn, retired, expired and revoked authority uniformly
return `organization.ErrForbidden` without revealing an organization. The returned
value is detached and retains every original proof dimension. Invalid canonical
input/scope returns `ErrInvalidInput`; caller cancellation and the repository's
read budget remain effective.

This repository-only service-to-service port is not a public discovery endpoint,
human authentication, provider selection or login authority. Consumers bind the
complete proof and revalidate its exact `DomainProofKey` through `GetDomainProof`
at their own acceptance boundary. The root `DomainProofReader` contract remains
unchanged, and authenticated management reads still use `DomainEvidenceService`.

## Composition and adoption

1. Apply the identity directory/credential/status, native session, authorization
   authority, protected risk/lockout, audit, outbox and lifecycle migrations.
   Add `MigrationSource` with an unused version to the same
   `go-migrations/v3.Runner` history. Audit owns its fixed cluster-role preflight.
2. Construct `NewRepository` from the migrated caller-owned primary pool.
3. Construct `NewContributor` with the native password profile, retained opaque
   session keys, policy identity/revision and finite limits.
4. Register it alongside kernel, audit, lifecycle outbox and native risk owners
   in the existing immutable `ContributorRegistry`. Construct the Coordinator
   with that registry and current command-query policy.
5. Construct `NewService` with those exact owners, real native SessionService,
   external authorization policy and matching root configuration. Risk must
   enforce native protected counters and current lockouts. No application
   organization store or UnitOfWork implementation is needed.

The canonical-ID callback validates the selected format; this adapter does not
invent a generator. Retain session keys while original sessions/pending commands
need them. All supplied pools/services are borrowed and must outlive calls.

## Public calls

Call `PrepareCreate(ctx, request, trustedCanonicalClientIP)`, persist its safe
`Recovery()` scope, then call `Execute(ctx, prepared)`. Preserve that exact value
for bounded retries. The client IP is transport-resolved, not a copied arbitrary
header. See the compiled example in `example_test.go`.

Inspect the receipt outcome. For `Unknown`, call
`Recover(ctx, currentAuthentication, retainedScope)` with a current genuine
session and policy. Recovery never rebuilds the command, re-delivers credentials
or renews original expiry. `Get` and `ListMembers` query current primary
membership on every call; no shared-cache closure is claimed.

`ListOrganizations(ctx, organization.ListOrganizationsRequest)` needs only the
current human's authentication, page limit and optional returned cursor. It
scans current active self-memberships using the existing tenant/user/organization
index, checks scoped authority and per-organization policy, then revalidates
after callbacks before disclosing metadata. No arbitrary subject, selection,
new schema, cursor-signing owner or application-written store is required.
See [listing semantics](../docs/list-organizations.md).

`OperationService.ListOrganizations` delegates this same current-user read to
its source without request-key admission or organization allocation. Limit is
explicitly required (1..200, no default); a returned cursor is at most 512 bytes
and belongs only to that tenant, subject and policy. Current authority remains
mandatory; empty/end pages invent no continuation and errors disclose no page.

Preparation can return preliminary root-policy errors such as `ErrLastOwner`.
Invariant denials discovered inside protected execution (quota or last-owner)
return the generic root `ErrForbidden` with `NotCommitted`; the native command
journal and audit retain a denial, not a dependency failure. The adapter uses
the Coordinator's supported typed denial rather than forwarding domain-only
sentinels that the Coordinator must sanitize. Terminal replay retains that
outcome and may return a nil error.

## Persistence and concurrency

`PrepareUpdateMember(ctx, organization.MemberRequest, trustedCanonicalClientIP)`
changes one exact active membership's static role. Current owners/administrators
can manage nonowners; only owners may grant or demote owners. The last owner
(this profile's recovery administrator) cannot be demoted. Membership and scoped
subject authority each advance once, and the organization policy epoch advances
once; counts and required protected audit/lifecycle commit in the same existing
Coordinator transaction. No new migration is required. Current reads and native
management operations use the new static role. Optional direct custom roles
are selected separately and do not confer static management authority.
Preserve the original prepared command and safe recovery binding. Exact
self-demotion history follows current membership/action/query admission, not
renewed manager privilege; other-target history retains current owner/admin
admission. See [static role updates](../docs/member-role-update.md).

`PrepareLeaveMember(ctx, organization.LeaveRequest, trustedCanonicalClientIP)`
uses the same coordinator and tombstone mutation as removal with its distinct
self-only `identity.organization.member.leave` command/policy. It advances the
organization policy and membership-scoped authority, not global credentials or
sessions. The final owner cannot leave. No new migration is required.
Current membership remains mandatory for historical disclosure: after leaving,
`Recover` denies until legitimate readmission, and old team bindings stay invalid.
See [self-leave semantics](../docs/member-leave.md).

The optional `OperationService.LeaveMember` facade instead accepts only a
`LeaveMemberOperationRequest` (current bearer, organization and exact version,
diagnostic correlation): no target, key or caller command. It derives self and
allocates the command through the same protected native transition. A matching
natural repeat returns the **actual original** coordinator receipt after
departure under a current verified-self session and explicit current leave and
command-query policies. The final session, original observation deadline,
organization/member epochs and scoped authority are revalidated after policy
callbacks. Missing history or a tombstone alone is not success. Unknown outcomes
retain their original binding and never cause automatic mutation replay.
Old natural input conflicts while a readmitted membership is active;
`RecoverOperation` may still disclose exact historical metadata to the currently
authorized self after readmission. Neither route grants membership or revives
old team bindings, and legacy `Service.Recover` keeps its membership requirement.

Before enabling that facade, install `LeaveOperationLookupMigrationSource` at
an allocated later version or in an **independent runner namespace**. It does
not alter an installed invitation migration prefix. Its partial unique index
on existing command effects `(tenant_id, organization_id, before_version)`
adds one narrow entry per committed leave and no entries for other operations.
The concurrent build runs outside transactions and requires explicit invalid-
index reconciliation if interrupted. Alternatively select
`LeaveOperationLookupTransactionalMigrationSource` for atomic migration runners
in a bounded operator window with transaction/lock timeouts: the build blocks
command-effect writes. Choose one variant, never both or a replacement for the
other variant's installed history. No new journal or result authority is added.

The selected [ownership-transfer profile](../docs/owner-transfer.md) uses
`PrepareOwnerTransfer` and the same `Execute`/`Recovery` boundary. Install the
password owner's selected action-proof migration and supply its native primary
source before enabling this operation. It requires an exact signed original
password proof for `identity.organization.owner-transfer`, at most 15 minutes
old, and fences the actual current session/credential and both memberships.
Both actor and target must have known-empty current MFA authority; bind their
exact MFA generations and fence them again before mutation and final commit.
An enrolled/unknown or changed factor generation denies despite a valid SFA
session. Use the MFA owner's actual authority migrations and initialized rows.
The source becomes `member`; the target becomes `owner`. Membership and scoped
authorization versions both advance, while member/owner counts are conserved.
There is no new organization migration or independent transaction owner.

`PrepareUpdate(ctx, organization.UpdateRequest, trustedCanonicalClientIP)`
uses the same `Execute`/`Recovery` path for bounded `Name`/`Slug` replacement.
It admits only current owners/administrators and fences the exact expected
organization version, original session, credential and current global/scoped
authorization. Tenant serialization protects slug uniqueness against both
create and update. Identical replacements return `ErrConflict` before execution;
stale versions and tenant-scoped slug collisions conflict without effects.
The existing migration already supplies these fields and uniqueness; no schema
upgrade or normalization change is introduced. Unmentioned future fields are
not cleared. Each successful update advances the organization/policy epoch by
one and atomically emits `organization.updated.v1` with protected audit action
`identity.organization.update`. Membership versions/counts and subject/global
authority remain unchanged. Names/slugs are absent from audit/outbox payloads.
Use authenticated `Get` for the current updated view, not historical recovery
as an authorization grant.

The fixed `organization` schema stores organizations, membership tombstones,
cardinality counts and exact participant effect bindings. Effect bindings are
participant evidence, not a second journal. Domain and scoped authorization
changes share the existing Work transaction with audit and lifecycle outbox.

Native Work owns admission locks first. The participant then acquires a tenant
lock before organization/member rows. This coarse correctness boundary protects
counts and last-owner invariants; no callback or external network work runs
under it. Membership removal changes only that organization's subject authority,
never global user/credential epochs. Tombstone reactivation never resets versions.

## Invitations

`InvitationMigrationSource` is a separate forward migration after the original
membership source. It preserves the installed migration bytes and stores only
safe recipient identifier/version, organization, member-only role, lifecycle,
expiry and delivery-effect fences. Revoking/removing an email identifier is not
blocked by an invitation foreign key; subsequent recipient admission fails.

`NewInvitationRepository` borrows the existing organization repository and real
initialized `delivery/postgres.EnqueueService`, with its exact retained policy
revision. The root `InvitationService` performs genuine session and action-policy
checks around this trusted port. Owner-only metadata additionally passes through
the delivery owner's current status authorization; an invitation ID alone grants
neither access nor evidence of a provider outcome.

Recipient preparation uses identity's bounded complete identifier partition and
`ResolveRecipient`, including current verified eligibility and independent
security epochs. Neither identity nor delivery SQL is copied. Listing closes
primary rows before delivery-owner calls; the1–100 bound also bounds per-item
status reads. One outer budget withholds an incomplete page rather than returning
partial metadata. This first profile makes no bulk-list throughput claim.

For native send/accept, also install `InvitationCapabilityMigrationSource` after
the invitation-read migration. It retains the original issuer envelope identity
and replay-key version privately, not the bearer or a second consumption ledger.
Existing invitation rows retain paired NULL values and cannot be accepted by
inferring custody from a presented proof.

Construct `NewInvitationService` with the same primary/session/policy owners,
actual shared issuer and preparation codec configuration, risk repository,
encrypted delivery contributor, renderer and status service. The issuer's
explicit maximum lifetime must cover the selected invitation lifetime (48 hours
by default); delivery dedupe must cover that lifetime plus 24 hours. Configure
`Delivery.PolicyVersion` and `ProviderVersion` from their retained delivery
profiles, and `StatusPolicyVersion` from `EnqueueConfig.PolicyVersion`, the
independent current status authorization revision. They are not interchangeable.

`PrepareSend` freezes an authorized genuine owner and the exact current verified
recipient. `Execute` repeats the current external action policy before native
reservation; prepared authority is not a cached policy allowance. It generates
custody only after the kernel acknowledges the
original protected preparation, then atomically persists the invitation, shared
one-use grant and encrypted delivery intent. Run the actual delivery owner's
worker separately; this service never calls the sender under a domain lock.
`PrepareAccept` binds the genuine recipient session and all original signed
organization/role/identifier/version/expiry scope. Its native execution consumes
that grant, creates or reactivates the actual member and organization-scoped
authority, and accepts the invitation in the same transaction. The primary
`invitation.accepted.v1` event is paired with a distinct `membership.created.v1`
event using the actual member versions. Existing membership is a conflict, not
an implicit successful accept. Get/List remain owner-only metadata operations;
neither projections nor recovery return bearer custody.

Persist `PreparedInvitation.Recovery()` before execution. After an unknown
outcome, pass that safe handle and current genuine authentication to `Recover`,
including on a new service instance. Historical metadata queries recheck the
current original actor and owning organization/recipient policy; they neither
require original execution expiry nor renew it. Send recovery reads the original
organization correlation from the sole kernel's frozen preparation declaration,
so acknowledged preparation can be observed and reconciled even before an
invitation row exists. Historical origin versions are not current authority;
current owner/action policy is checked separately. Legacy or missing durable
correlation fails closed rather than guessing that an unobserved send did not
commit. A caller-selected different organization cannot redirect reconciliation.

Legacy send and acceptance recovery re-read the submitted session after all
disclosure-policy callbacks. Send also fences the exact current organization,
owner membership and scoped authority; acceptance re-reads the organization,
verified recipient, invitation and any existing target membership. A withdrawal
during either callback returns no historical projection. This does not require
membership for an intended recipient whose acceptance rolled back, change the
original outcome or expiry, renew execution authority, or regenerate delivery.

A definitive failed acceptance retains `NotCommitted` for its original command
and terminal-releases the unused grant under the shared capability owner's
contract. Zero uses does not make the proof reusable: a new command using it is
denied. Domain, scoped authority and lifecycle writes roll back, but the pending
invitation metadata remains until later lifecycle handling. An owner may send a
new independent invitation within the pending limit; this profile allows that
alongside an existing pending invitation. It does not silently reissue custody,
resend delivery, cancel the old invitation or reclaim its pending-limit slot.
Other full-goal profiles remain unimplemented.

### Invitation resend and supersession

For initiating-key callers, `InvitationOperationService.Resend` accepts the
neutral `InvitationResendOperationRequest`: current bearer authentication, one
original key, exact organization/invitation IDs and versions, and correlation.
It borrows the same selected owners and custody keys as `Send`, but retains a
distinct authenticated resend frame; existing Send envelopes do not change.
Only the winning initial mapping executes the exact native preparation. Matching
keys recover the original outcome under current owner/administrator, session,
scoped authority and verified-recipient fences, without preparing or signing
again. Changed intent or configuration conflicts. No invitation-ID allocation,
recipient/role override, deadline extension or new journal is involved.

The neutral `InvitationResendOperationResult` preserves the `StoreResult` and
projects only the original command's authorized delivery state, never its effect
ID or invitation proof. Zero means no authorized observation, not Queued. A
known commit remains visible if a later status lookup fails, with zero delivery
state and an error. Later resends cannot redirect an original key to the newest
delivery. The same request-key/preparation/expiry and native resend migrations
remain required; pools and configuration remain borrowed.

Install `InvitationResendMigrationSource` at an unused permanent version after
the expiry migration, before selecting resend. Previous migration bytes and
version1/2 rows remain unchanged. The forward schema retains an issued version
and the original resend command's delivery effect on the existing domain effect
record. Pending `Version == IssuedVersion`; a durable terminal transition is
one version later. Natural expiry still projects the pending issued version
without writing. Older binaries fail closed on later pending versions; do not
use them to accept a resent invitation. Then install
`InvitationDeliveryIndexMigrationSource` with a native runner, outside any
transaction, before composing the organization deletion delivery consumer,
which refuses construction without its valid index.

`PrepareResend` requires a current genuine owner/administrator, exact pending
invitation and organization versions, and the original current verified email
recipient. It accepts no role/address override. Preparation issues nothing.
The existing kernel acknowledges original preparation before the real issuer
generates one successor and transfers its proof into encrypted delivery custody.
One commit replaces this same invitation's proof/version and delivery effect,
with `invitation.resent.v1`, canonical standard-retention
`identity.organization.resend_invitation` audit and original command effects.
Recipient, identifier/version, member role, creator and original exclusive
deadline are unchanged. No membership or organization authority epoch advances.
The predecessor cannot accept after that commit, including a prepared acceptance
or a new service holding the original proof. A failed transaction preserves the
predecessor and rolls back successor, delivery, audit and lifecycle effects.

Use `ExecuteResend` for a typed `InvitationResendResult`; generic `Execute`
keeps the core receipt/IDs contract unchanged. A non-nil `Delivery` observes
only this original command's effect ID and delivery-owned state, never a proof,
address or the invitation's latest delivery. Provider acceptance is not confirmed
receipt. Administrators can use this result without widening owner-only
`Get`/`List`. An unknown or failed outcome has no invented delivery state. If
commit is known but the later authorized status read fails, the result retains
that committed receipt and returns an error with `Delivery == nil`.

Retain the same prepared command for retries and persist its safe `Recovery()`
handle before execution. Use `RecoverResend` with current genuine authentication
for code-free history, including after process reconstruction, later resends or
acceptance. Current manager/session/scoped authority, action and recovery policy
remain mandatory; the existing metadata owner applies its own delivery policy.
Historical results describe the original transition and original delivery, not
fresh issuance. Neither retry nor recovery signs again, renews the deadline,
redelivers or creates a new journal.

### Explicit invitation expiry

`InvitationService.Expire(ctx, organization.InvitationExpireOperationRequest,
trustedCanonicalClientIP)` initiates **natural-repeat** expiry with an internally
allocated command. It binds exact invitation/organization IDs and versions and
the original `InvitationConfig.ExpirationReasons` allowlist; there is no key,
caller command ID, arbitrary reason policy or recipient proof. Empty reason
configuration still disables expiry. Correlation is diagnostic, not intent.

Before enabling this wrapper, install the independent additive
`InvitationExpireOperationMigrationSource` after the selected invitation
migrations at an unused permanent version. It adds nullable original organization
epoch/reason fields to the existing atomic command effect and a partial unique
index on tenant, organization, invitation and original invitation version. This
is not a separate receipt journal. Raw `PrepareExpire`/`Execute` remains compatible
without the optional wrapper migration; legacy effects remain NULL and cannot
be backfilled from current terminal state. The transactional build scans existing
effects and blocks writes: use an explicit bounded maintenance window with
transaction/lock timeouts and provision table/index/WAL headroom before activation.
It retains one index entry per expiry, excludes unrelated operations and adds no
new update path; row/key sizes and build exposure remain workload-dependent.

Reconstructed matching requests return only the actual original committed
receipt under the original actor's current manager/session authority. Changed
registered reason or original organization epoch conflicts. A terminal row is
not a receipt, and missing/legacy history fails closed. Historical disclosure
rechecks current authority through the existing owner and never renews proof,
creates another command effect or replays unknown work. An initial Unknown is
returned immediately: retain its original binding and use `Recover`; natural
syntax cannot discover an unattached/uncommitted original command.

Install `InvitationExpiryMigrationSource` at an unused permanent version after
the rejection migration. It preserves installed migration bytes, existing
rows/custody and original natural deadlines. Earlier readers fail closed on
the new stored terminal state. Select bounded, unique registered non-secret
codes in `InvitationConfig.ExpirationReasons`; empty configuration keeps expiry
disabled. The risk owner must supply the canonical privileged expiry profile:
an unsupported or default-deny classification is not bypassed by this adapter.

`PrepareExpire` requires a current genuine owner/administrator, exact
organization/invitation versions and a registered reason. Recipient credentials
and invitation proofs confer no administrative authority. Explicit expiry may
close a live invitation early or terminalize a still-pending elapsed row. Safe
metadata uses `InvitationExpired` at issued version+1 for the committed terminal
state; the natural-deadline projection retains the issued version and performs no
write. `ExpiresAt` always retains the original natural deadline.

One existing-coordinator commit stores terminal state/version, reason, canonical
`identity.organization.expire_invitation` audit (standard retention),
`invitation.expired.v1` event and command effect. The pending-row fence is shared
with acceptance, so every outstanding old proof loses authority without changing
membership or organization epochs. Audit/outbox failure rolls the terminal
effect back. This neither recalls delivery nor rotates or reissues any proof.

Retain the original `PreparedInvitation` for exact keyed retries; changed reason
is changed command intent. Persist its safe `Recovery()` handle before execution.
After an unknown COMMIT, `Recover` authenticates the original current
owner/administrator and rechecks native session/member/scoped authority after
disclosure callbacks. No original proof, regenerated command or second journal
is needed. Terminal expiry does not restore authority after the natural deadline.

### Recipient invitation rejection

For initiating callers, `InvitationService.Reject(ctx,
organization.InvitationRejectOperationRequest, trustedCanonicalClientIP)` accepts
current bearer authentication and exact organization/invitation IDs and versions.
This is a **natural repeat**, with no key, caller command ID or invitation proof.
Only the current verified intended recipient may initiate or retrieve its
original outcome. Organization membership, manager permission and unrelated
Get permission are not required and cannot substitute for recipient authority.

Install `InvitationRejectOperationMigrationSource` at an unused permanent version
after the selected invitation migrations before enabling `Reject`. It adds
nullable original organization-version correlation and a bounded partial unique
index to existing rejection effects, not a new journal. The optional cancellation
operation migration is independent and is not required. The transactional build
blocks writes; select a bounded operator maintenance window with configured
transaction/lock timeouts. Legacy effects remain NULL; no current organization
epoch is fabricated as their original admission. Raw explicit rejection remains
compatible without this optional migration.

A reconstructed matching natural request, including a new diagnostic correlation,
returns only the actual original committed binding, transition and audit metadata
for that recipient. Exact original versions and current verified recipient,
session, organization and disclosure authority remain mandatory. A rejected or
absent row is not success, and legacy NULL correlation fails closed. Historical
lookup neither executes again nor consumes another risk counter, capability or
outbox effect. An initial Unknown returns immediately without redispatch: retain
its receipt binding and use existing `Recover`. The committed-effect lookup
cannot identify an unattached/uncommitted original from request syntax alone.

Install `InvitationRejectionMigrationSource` at an unused permanent version after
the cancellation migration before enabling `InvitationService.PrepareReject`.
The additive schema preserves pending/accepted/cancelled rows; older binaries
fail closed when reading the new rejected state. The current authenticated,
intended verified recipient supplies `InvitationRejectRequest` with exact
organization/invitation versions. No membership, administrative actor override
or invitation proof is accepted as recipient authority.

`Execute` uses the existing coordinator and current session/directory fences.
One commit changes only the pending invitation to its next rejected version and stores
the canonical `identity.organization.reject_invitation` audit,
`invitation.rejected.v1` event and command effect. Retention is `standard`, as
declared by the canonical SECURITY_EVENTS invitation profile; prior send/accept
retention is unchanged. Organization/membership authority is not advanced.
The original capability may remain cryptographically valid, but its native
pending-row fence cannot authorize acceptance after rejection. Acceptance and
rejection serialize through the same existing tenant/organization transaction.

Retain the original `PreparedInvitation` for keyed retries and persist its safe
`Recovery()` handle before execution. An unknown COMMIT response must be resolved
through `Recover` with a current genuine recipient session, without a proof,
new command ID or reissue. Listing/get surfaces return only safe terminal
metadata. Rejection itself does not resend, explicitly expire or recall delivery.

### Pending invitation cancellation

For initiating callers, `InvitationService.Cancel(ctx,
organization.InvitationCancelOperationRequest, trustedCanonicalClientIP)` accepts
current bearer authentication and exact organization/invitation IDs and versions.
This is a **natural repeat**, not an initiating-key operation: there is no client
key, caller command ID, recipient override or proof. The existing native owner
allocates and executes one exact preparation. Current recipient withdrawal does
not prevent a manager from revoking the prospective invitation grant.

Before selecting `Cancel`, install `InvitationCancelOperationMigrationSource` at
an unused permanent version after the installed invitation migrations. It adds
nullable original organization-version correlation to the existing command
effects and a bounded partial unique cancellation index, not a new journal.
The transactional build blocks writes; use an explicit bounded maintenance
window with configured transaction/lock timeouts. Existing effects remain NULL
and cannot be upgraded from today's organization version. Legacy/raw explicit
cancellation does not require this optional migration and remains unchanged.

A reconstructed identical natural request, even with a new diagnostic
correlation, retrieves only the actual original committed binding, invitation
transition and audit metadata for that original actor. Exact original versions
are still required; current manager/session/action/recovery/scoped authority is
rechecked through the existing owners. A cancelled or absent row is not success,
and legacy NULL correlation fails closed. Historical lookup performs no new
execution, risk-counter use, outbox publication or proof consumption. An initial
Unknown returns immediately without redispatch: preserve its receipt binding
and use existing `Recover`. The committed-effect lookup does not identify a
pending/uncommitted original command from request syntax alone.

Install the forward-only `InvitationCancellationMigrationSource` at a permanent
version after all already selected organization migrations before calling
`InvitationService.PrepareCancel`. Installed invitation migration bytes remain
unchanged; existing pending/accepted records and original issuer custody survive
the upgrade. `InvitationCancelRequest` selects exact organization and invitation
versions and current owner/administrator authentication. Recipient email removal
or suspension does not by itself block cancellation.

Execution uses the existing risk/coordinator/current-session, organization,
membership and scoped-authority owners. It atomically advances the live pending
issued version to its next cancelled version, persists the required standard-retention
`identity.organization.cancel_invitation` audit and `invitation.cancelled.v1`
outbox event, and records the original result. It neither sends another message
nor consumes/reissues a capability. An already queued/sent invitation may still
arrive, but its proof cannot authorize acceptance. Acceptance independently requires
the exact current pending issued version;
accept/cancel contention has one terminal winner, and an unsuccessful acceptance
cannot retain provisional membership or capability consumption. No organization
policy epoch or global credential is changed because cancellation withdraws a
prospective grant, not existing membership authority. Cancelled rows cannot be
reused by this API; old readers encountering the new state fail closed.

Persist the existing safe `PreparedInvitation.Recovery()` handle before
execution. Cancellation recovery needs no original bearer/proof but does require
a current genuine session for the original actor and current owner/administrator
authority in the exact owning organization. Both external disclosure decisions
are followed by the existing native session/member/scoped-epoch fence; original
freshness is never renewed. Unknown results are reconciled through the sole
kernel, not replaced by a new cancellation command. Expired projections are not
live pending invitations and are not cancelled by this finite profile.
An original prepared cancellation retry that finds a retained result uses this
same current disclosure policy, while retaining its original freshness interval;
an old management membership cannot authorize replay of its historical receipt.

### Current recipient listing

`InvitationService.ListMine` implements the distinct
`identity.organization.invitation.list-mine` action. It authenticates the human
recipient through the existing session owner, reads that user's current verified
email identifiers through the native directory owner, and evaluates current
self-list policy on `identity.user`. It does not require organization membership
or reuse administrator `Get`/`List` or delivery-status authority.

All retained invitations in supported lifecycle states with the exact current
recipient user and verified identifier ID/version are visible; pending records
project expired at exclusive expiry. Removed, unverified or superseded identifier
versions cannot reveal historical invitations. Organization membership and retained
organization status do not filter this safe history: listing reveals no organization
view or acceptance grant, and later acceptance still enforces current organization
authority. Unknown future persisted states fail closed rather than disappearing.

Pages contain only `Invitation` metadata, no address, delivery ciphertext/status,
capability or bearer. Limit is1–200. The scope-bound opaque cursor uses C bytewise
invitation-ID order; installed `PRIMARY KEY(tenant_id,invitation_id)` makes that
key unique even across organizations within one tenant. It is not a snapshot:
earlier additions require restarting. Both policy callbacks are followed by live
session and exact directory/identifier/page revalidation without renewing original
freshness. Late cancellation or authority changes return no partial page.

Install `InvitationRecipientIndexMigrationSource` at a permanent later version
before selecting this read. It creates the recipient/identifier/version/keyset
index concurrently, outside a transaction, without rewriting installed migrations
or rows. An interrupted invalid build must be inspected/reconciled through the
migration owner before activation; it is not hidden by `IF NOT EXISTS`.

The query supplies at most128 verified-identifier partitions from the directory's
existing limit. Each partition emits at most Limit+1 candidates before merging
at most25,728 candidates into a final <=201-row page. The exact-prefix index avoids
filtering unrelated historical identifier versions; context still bounds work
under MVCC churn or adverse planner conditions. It adds one retained immutable-key
index entry per invitation, without indexed mutable lifecycle/delivery columns.
This costs storage and insert/delete maintenance; no existing index is removed.

The isolated plan regression captures SQL/bindings from the actual public read,
compares normal-planner scans with and without only this index on20,003 controlled
history rows, and records tuple/buffer work plus heap/index sizes. Those added rows
are a storage-volume fixture, not issuance evidence. This proves that selected
access path and populated rollout, not deployed latency, global concurrency,
production frequency, future retention growth or production write cost.

### Current recipient detail

`InvitationService.GetMine` selects exactly one current-recipient `Invitation`
using the same native directory, verified identifier ID/version set, safe row
decoder and current self-list policy as `ListMine`. The owner-only manager Get
and delivery status path remain distinct. The exact stored selection uses the
installed tenant/invitation primary key and intersects it with the same current
recipient and verified identifier scope. No additional migration or index is
needed and no invitation or delivery state is written.

The selected storage regression exercises both recipient projections over
8,192 controlled retained invitation rows and compares the directory epoch,
safe identifiers and exact metadata. Its native query plan checks the installed
primary key and records measured row work, buffers and timings. These synthetic
fixtures establish native positive read and query-shape evidence, not genuine
session issuance or a deployed end-user journey.

## Optional native teams

Install `TeamMigrationSource{Version: ...}` after the installed organization
migrations, then set identical positive `Core.Teams` and `ContributorConfig.Teams`.
Zero disables teams, including contributor operation advertisement; existing
membership/invitation migrations and command fingerprints are unchanged.
The forward migration preserves populated organizations/static memberships and
adds tenant/organization-scoped teams and version-bound membership tombstones.

The public `Service` provides create/add/remove preparation and team/member/mine
reads with the root request types. It uses the same `PreparedCommand`, `Execute`
and `Recover`, sole coordinator, protected audit and lifecycle outbox. Queries
use bytewise exclusive-ID cursors, 1..100 rows, over current primary state, not
retained snapshots. Ordinary members may inspect only their own team's members;
owners/admins may list all teams. Exact original session, current actor/target
membership and identity are fenced through the protected commit. Team changes
advance the shared organization epoch and the directly changed subject's scoped
authorization epoch, not global session authority or roles. An organization
remove/re-add does not restore any previous team binding: explicit re-admission
uses the new organization-member version and retained team-binding version.

The genuine password consumer continues through team create, compatible member
add, all three read surfaces and removal denial. Focused native tests additionally
cover quotas, duplicate contention, scope, authority withdrawal, rollback,
lost acknowledgement recovery and a populated forward migration. The optional
[team lifecycle profile](../docs/team-lifecycle.md) adds exact get, bounded name
update and terminal deletion after `TeamLifecycleMigrationSource` and explicit
`Teams.LifecycleVersion: 1`. Direct custom roles use their separate explicit
profile; its explicit team-binding option adds inherited permissions. Active
selection and HTTP composition remain unselected.

`Repository.ReadActiveTeamSelection` is the detached membership lookup for
an active-team preference. Supply the authenticated tenant and human plus
the requested team. If the original session selects an organization, only
that exact scope is considered. Otherwise exactly one live, locally held
matching team membership is required across the human's organizations.
Missing, incompatible and ambiguous membership are denied without an
observed selection. A manager role or directory grant does not substitute.
The result contains original membership versions; it grants no access
and does not persist the preference. The caller must fence the exact
memberships again in protected Work before committing.

`Repository.RequireActiveTeamSelection` provides that fence inside the
registered active-team participant's original Work. It retains the exact
current organization, member, team and team-membership locks through commit.
The participant must derive the expected versions from its original command
and still owns authentication, session, CSRF, policy and the preference write.

Recovery re-reads the submitted native session and the original current
organization/member role, policy and scoped-authority epochs after external
callbacks, including the kernel disclosure policy. A callback's allow cannot
preserve withdrawn authority or disclose a retained receipt. This shared check
also protects metadata-update recovery; another legitimate current session for
the same actor can still recover the exact original command binding.

## Verification and release

The `integration` suite requires `GOLIB_ORGANIZATION_TEST_POSTGRES_DSN` identifying
an isolated **task-owned cluster**, not a shared fixture: native audit roles are
cluster-wide. It creates/drops one exact database and audit roles. Real native
owners exercise rollback, contention and lost successful PostgreSQL COMMIT
responses. Those fast partition fixtures deliberately seed controlled identity
records; they are not genuine sign-in evidence.

`GOWORK=off go test -tags=integration -run '^TestSharedDirectoryConsumer$' .`
uses the native user and organization import APIs in one tenant on one
PostgreSQL database. Both configure the same directory workload, use the
ULID parser to validate supplied IDs, and retain those IDs verbatim. The
organization import additionally requires a separate current human owner.
The test checks retained replay, stale and conflicting snapshots, and
terminal source mappings; a separate authorized local restore cannot
resurrect an organization source tombstone.

`TestOrganizationGenuinePasswordConsumer` separately composes public
`go-identity/reference` owners on the same primary: two users take actual
signup, native queued verification delivery, capability confirmation and
password sign-in before their issued sessions drive organization
create/get/update/admit/list/remove and scoped denial. Real owner and
administrator metadata updates preserve membership authority, while a genuine
member is denied. Only the bounded email sender
and outbound HIBP HTTP response are controlled provider seams. No user,
credential, authentication proof or session is inserted manually in that case.
The same case continues through actual invitation send, captured encrypted
delivery and recipient acceptance; it checks concurrency, exact paired lifecycle
events, wrong-scope denial, failed-accept terminal release, tombstone versions
and lost-COMMIT recovery through a new service and fresh password session.
From `postgres/consumer`, run
`GOWORK=off go test -tags integration -run TestOrganizationGenuinePasswordConsumer`.
This remains the finite single-factor password profile, not full platform
qualification or proof of unselected authentication/session profiles.

`TestOrganizationGenuineHTTPConsumer` adds the published optional
`go-identity/http/organization` leaf over the actual `OperationService`, without
an application adapter. Two users take the same genuine public Reference
signup/verification/sign-in path, then use their issued opaque sessions as
strict Authorization bearers over HTTPS. The selected feature supplies only
create/get/member-list/add/remove; omission supplies no routes or OpenAPI paths.
The case checks original keyed retries, changed-intent conflict, exact non-keyed
repeat removal, last-owner denial and current revoked-session denial. Each
successful HTTP result is matched against fresh native original recovery and
its real journal, domain effect, protected audit and lifecycle outbox rows.
Administrative admission uses the genuine PostgreSQL strict atomic backend and
native atomic schema; keyed retries still consume distinct HTTP debit records.
Actual responses are validated against the selected structured OpenAPI schemas.
From `postgres/consumer`, run this bounded case with
`GOWORK=off go test -tags=integration -run '^TestOrganizationGenuineHTTPConsumer$' .`
against the same task-owned-cluster requirement above. This is public leaf/native
consumer proof, not Reference startup composition, browser/active-selection
support, invitations, teams or complete identity-platform qualification.

Root and adapter are independently releasable experimental modules. Public pins
must refer to published commits; permanent local replacements are unsupported.
See the [root API/exclusions](../README.md), [security](../docs/security.md) and
[release notes](CHANGELOG.md).

## Lifecycle observers

`ServiceConfig.LifecycleObservers` lists observers that are told, after an
organization archive commits, that credentials issued before it may be retired.
Observers are best-effort only. Each runs outside the archive transaction once
per committed result returned to a caller, including an exact keyed retry. All
observers run concurrently under one deadline of `Core.MaximumDuration`,
detached from the caller's cancellation, and the archive returns once every
observer has returned; no observer goroutine outlives the call. Observers must
return promptly once their context is cancelled: this is a hard contract, and
a non-cooperative observer delays the archive's response. A panic is
contained. Restore notifies nobody. An observer's
error never changes the committed archive, and a crash between commit and the
call skips it, so a durable consumer must run its own reconciliation sweep.
Observers must be idempotent and honor cancellation.
