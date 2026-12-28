# Changelog

## Unreleased

- Add `ArchiveSecurityKeyPrimary`, `RestoreSecurityKeyPrimary`,
  `OwnerTransferSecurityKeyPrimary` and `DeletionPlanConfig.SecurityKeyPrimary`:
  a security-key enrolled owner's profile for each organization owner
  action, built on `mfapostgres.NewOrganizationActionSecurityKeyFactorSource`.
  A command selects and restores the profile of exactly its proof's kind
  (TOTP, OTP or security key); a kind without a profile is refused. The
  security-key proof is also bound to the command's organization record.

- `DeletionClosureService.AdmissionEvent` refuses a closed cascade with
  `ErrConflict`, archived-held as well as deleted. It returned the event of
  any admitted cascade, so a reconciler re-ran the consumers a held
  deletion closed without, and their acknowledgements failed as conflicts
  instead of the repeat answering its closure.

- Add `DeletionPlanConfig.OTPPrimary`: with `MFAPassword`, an OTP-enrolled
  owner retains a deletion plan and deletes the organization with a
  delete-bound OTP step-up proof
  (`mfapostgres.NewOrganizationActionOTPFactorSource`). With `MFAPassword`,
  deletion needs a TOTP or an OTP profile. A command uses the profile of
  its proof's kind at retention, at admission and on restore, and deletion
  Work no longer refuses OTP or security-key sessions.

- Add `ContributorConfig.ArchiveOTPPrimary`, `RestoreOTPPrimary` and
  `OwnerTransferOTPPrimary`: with `MFAPassword`, an OTP-enrolled owner
  archives, restores or transfers ownership with an action-bound OTP
  step-up proof. With `MFAPassword` each of these operations needs a TOTP
  or an OTP profile. An MFA-enrolled owner's command
  now uses the profile of its proof's factor kind, at preparation and when
  restored, and a kind without a profile is refused, never another. These
  actions now admit sessions completed by TOTP, OTP or a security key and
  fence that session factor
  (`mfapostgres.RequireActionPrimarySessionFactors`); deletion follows
  through `DeletionPlanConfig.OTPPrimary` (see above), and
  `DeletionPlanConfig.TOTPPrimary` must be a TOTP source.

- Breaking: `DeletionClosureConfig.ConsumerKeys` is required. It names each
  consumer's own evidence keys (current and retained, at most 64), and
  `Acknowledge` and the in-Work audit acknowledgement record an
  acknowledgement only when it verifies under one of its own consumer's
  keys; another consumer's key is forbidden. `AcknowledgeOrganization`,
  `AcknowledgeAuthorization` and `AcknowledgeAuthorizationCache` refuse a
  key not listed under `organization`, `authorization` or
  `authorization/valkey` as forbidden before any work. A missing, empty or
  zero key, the same key material at any version under two consumers or
  twice under one, or an `Audit` port without `audit` keys is refused at
  construction.

- `DeletionPlanConfig.TOTPPrimary` selects the delete-bound TOTP step-up
  source for TOTP-enrolled owners. It is required exactly when the
  organization service selects `MFAPassword`, must be a TOTP source for
  delete with the profile's proof audience, and is refused otherwise; the
  plan and the admission pick it or `Primary` from the owner's enrolled
  factor version.

- `MFAPassword` admits password sessions completed with OTP or a security
  key, beside TOTP, for membership, invitation, role, team and team
  selection actors; Work fences the session's own factor through
  go-identity's `RequireOrganizationActorSessionFactor`. Recovery-code
  sessions still deny. Owner transfer, lifecycle and deletion step-ups
  take TOTP or OTP profiles (see above).

- Add `Repository.ObserveDeletionPending` and `RequireDeletionPending`, the
  fence a service actor working on a deleted organization's data holds in
  place of the active-organization credential authority. Both admit only an
  archived organization with exactly the cited cascade generation admitted
  and unclosed, at its version and credential epoch with its legal hold,
  and refuse any other state as forbidden; `RequireDeletionPending`
  share-locks the organization row in the caller's Work. A pending deletion
  can be held before it closes, so a caller that erases data must skip that
  erasure unless the observation is unheld. Missing deletion or
  credential-epoch storage is unavailable.

- Add `InvitationDeliveryIndexMigrationSource`, a concurrently built
  partial index over each organization's invitation send and resend
  effects. The organization deletion delivery consumer reads it to find
  every invitation delivery, including a send replaced by a resend.

- Add `DeletionClosureService.AcknowledgeAuthorizationCache` and
  `Repository.AdvanceProviderRoleProjectionForDeletion`, the
  authorization/valkey deletion consumer. The deletion path admits only the
  archived organization with that cascade generation pending: the selected
  provider role projection of the deleted organization advances to its
  archived version, which is acknowledged applied. A projection selected for
  another organization holds none of its entries and acknowledges
  not-applicable.

- `DeletionClosureConfig.Audit` applies the frozen audit consumer inside the
  closure Work: once every other consumer has settled, an unheld Close hands
  the cascade's admission event, the audit contract version and the kept
  admission binding (`DeletionAdmissionBindingMigrationSource`) to the audit
  check before any closing write, then records its acknowledgement with the
  closure. A refusal aborts the closure. Without an audit check, or for a
  deletion admitted before the binding table, the deletion stays pending.

- Add `DeletionClosureService.AcknowledgeAuthorization`, the authorization
  deletion consumer. Each call removes up to its limit of the deleted
  organization's live grants (role and team role bindings, custom roles,
  provider role grants, directory membership and directory team role grants)
  and acknowledges applied once none remain, so closure waits for every grant
  to be removed. Under a held or unknown legal hold it only revokes: provider
  role grants and directory team role grants keep their records, which the
  archived organization already denies, and nothing is acknowledged.

- `DeletionClosureService.AcknowledgeOrganization` records the
  organization's acknowledgement once per cascade, serialized on the frozen
  manifest row, and refuses a closed cascade. `SettledConsumers` lists the
  frozen-manifest consumers a reconciler must not re-run: applied,
  not-applicable, or an external consumer's unsupported delete.

- Add `DeletionWaiverService.Waive`, the privacy administrator's audited
  waiver command. It records the waiver in `organization.deletion_waivers`,
  advances the organization version, carries `deletion.waiver_consumer` and
  `deletion.waiver_purpose` on its success audit, replays per request key, and
  recovers through the same administrator's legal-hold read.

- Breaking: admission freezes the plan's consumer manifest per cascade in
  `organization.deletion_cascade_consumers` (`DeletionManifestMigrationSource`,
  required before admitting deletions), and closure and acknowledgements read
  it instead of a configured profile; `DeletionClosureConfig.Profile` is gone.
  A consumer installed after admission never blocks an older cascade. Closure
  completes locally with an external limitation (status 8) when every other
  consumer is complete and each remaining external consumer's latest
  acknowledgement is an unsupported external delete with a waiver in the
  append-only `organization.deletion_waivers`, which the database admits only
  for external consumers of unclosed deletions.

- Add terminal deletion closure. `DeletionClosureMigrationSource` adds the
  append-only `organization.deletion_acknowledgements` and
  `organization.deletion_closures` tables and a guard that makes the
  `deleted` state reachable only from an unheld, closed cascade and final
  once reached. `DeletionClosureService.Acknowledge` records a consumer's
  sealed lifecycle acknowledgement for the pending cascade, and
  `AcknowledgeOrganization` records the organization's own. `Close` runs
  as the configured reconciler service account with
  organization.deletion.close: it re-reads the hold under the row lock,
  closes a held or unknown hold as archived-held, and closes as deleted
  only when every manifest consumer acknowledged applied or not-applicable
  at its exact contract version. Deletion keeps the slug for the tombstone,
  replaces the name with `deleted`, removes memberships, team memberships
  and role bindings, and marks custom roles deleted. The success audit
  carries the outcome as `organization.deletion_closure`.

- `ContributorConfig.MFAPassword` now combines with `ActiveOrganization`
  and `ActiveTeam`. Organization selection uses the session MFA selection
  effect, which fences the session's TOTP factor generation in Work, and
  active team selection fences it beside the actor's password and policy.
  The session graph must select `OrganizationMFAPassword` and install
  `OrganizationMFAPasswordRecordMigrationSource`.

- A single-factor owner may transfer ownership to a TOTP-enrolled member:
  Work fences the target's factor generation enrolled or not.

- Add `ContributorConfig.ArchiveTOTPPrimary`, `RestoreTOTPPrimary` and
  `OwnerTransferTOTPPrimary`. With `MFAPassword`, a TOTP-enrolled owner
  archives, restores and transfers with an action-bound TOTP step-up; Work
  fences the session factor and, for a transfer, the target's factor
  generation enrolled or not. Owner transfer and lifecycle no longer conflict
  with `MFAPassword` when their TOTP profiles are selected.

- Breaking: deletion plans are retained under their own operation,
  `RetainDeletionPlan` (identity.organization.deletion-plan), and request-key
  route, so one request key may serve a plan and its admission. Deployments
  must grant identity.organization.deletion-plan on identity.request-admission
  for plan retention; the delete-action proof is still checked against
  identity.organization.delete. Plans retained under the earlier binding no
  longer open. `ValidateDeletionPlanConfig` runs every
  `NewDeletionPlanService` check that needs no database, for startup.

- Breaking: deletion admission cites its plan by organization, version and
  digest, as v1's delete request does. `DeletionAdmissionRequest` drops
  `Plan` (the original Retain request) for `OrganizationID` and
  `OrganizationVersion`, which with `PlanDigest` cite the plan as Retain
  returned it. `DeletionPlanIndexMigrationSource` adds the append-only
  `organization.deletion_plans` index: `Version` creates the table with its
  INSERT-only and TRUNCATE guards in the same step (its SQL depends on no
  other selection), and `LookupVersion` builds the unique
  (tenant, organization, organization version, plan digest) lookup index
  concurrently, so a cited digest names at most one plan. Retain writes the
  acknowledged plan there once, and a retry writes it after a lost write.
  Admit checks the owner and delete policy first, then reads the indexed
  plan and takes its cascade key from that row; a digest not indexed for the
  organization at that version, or one that no longer rebuilds under the
  current consumer manifest, is a stale or unknown plan (`ErrConflict`). Any
  current owner can admit a retained plan with their own fresh delete proof.
  Admission requires the plan's archive time to equal the organization's own
  archive time under the row lock, so the restoration window never rests on
  the index alone. Admit returns `DeletionAdmissionResult`: the receipt plus,
  for a committed admission, the generation-bound cascade it admitted as
  deletion-pending. Apply both index steps before using Retain or Admit:
  `NewDeletionPlanService` now takes a context and fails closed
  (`ErrUnavailable`) unless the table, both guards and a valid unique lookup
  index exist.

- Native organization deletion admission. `DeletionCascadeMigrationSource`
  adds the append-only `organization.deletion_cascades` table, the
  deletion-pending state, with INSERT/UPDATE/DELETE and TRUNCATE guards.
  `DeletionPlanService.Admit` admits deletion of an archived organization
  against a retained plan: in one Work it locks the organization row and
  requires the plan's version, the current owner, an elapsed restoration
  window, no existing deletion and an Unheld legal hold equal to the prepared
  one, consumes the fresh delete proof, advances the organization version and
  writes the cascade row with audit and outbox. A placed or uninitialized
  hold is journaled as a terminal refusal (`ErrForbidden`,
  `ErrHoldUninitialized`), and same-key retries return the original receipt
  or refusal. The organization stays archived; restore is refused while a
  deletion is pending. Terminal closure is separate.

- Organization legal-hold reads and changes no longer join or fence
  organization membership: the configured privacy administrator is
  membership-free and tenant-bound, so an organization's own owners cannot
  place, release or block its hold. Hold recovery is authorized by the
  legal-hold policy alone and requires the currently configured actor, so
  rotating it stops the previous administrator recovering its own earlier
  receipts (fail-closed, intended).

- Add native organization legal-hold state. `OrganizationHoldMigrationSource`
  adds nullable `deletion_legal_hold` and `deletion_legal_hold_version` columns
  without rewriting the table (existing rows read Unknown, never unheld), a
  shape constraint validated separately, and a guard trigger that couples
  every hold change to an organization version successor, refuses erasing a
  held or Unknown organization, refuses TRUNCATE, and refuses an insert that
  pre-initializes a hold. `Repository.ReadOrganizationHold` serves the
  root `OrganizationHoldReader`. `NewOrganizationHoldService` is the Go-only
  owner: `Change` initializes (unheld or held), places or releases a hold,
  fenced by the organization and hold versions under the organization row
  lock, with keyed idempotent receipts, audit and outbox. Deletion Work reads
  the hold under the same lock.

- Add `ContributorConfig.MFAPassword`: organization mutations, including
  invitations, then admit completed password/TOTP sessions. Work fences the
  session's original TOTP enrollment and factor generation beside the actor's
  directory, password and policy, and single-factor password sessions stay
  admitted. OTP and recovery-code MFA sessions deny. It cannot be combined
  with active organization, active team, owner transfer or lifecycle.
  `ServiceConfig.Core.MFAPassword` and the invitation service's
  `Core.MFAPassword` must match it.

- Add `ServiceConfig.LifecycleObservers`: each `LifecycleObserver` is told after
  an archive commits, outside its transaction, so a credential owner can retire
  that organization's credentials durably. An observer error never changes the
  committed archive; consumers must also reconcile, since a crash can skip it.
  Observers run concurrently under one `Core.MaximumDuration` deadline and are
  joined before the archive returns; they must honour cancellation. Keyed
  archives notify once per call.

- The credential authority fence (`RequireCredentialAuthority`,
  `RequireProviderDeletionAuthority`), provider JIT membership and directory
  membership no longer refuse an organization observation whose repository
  clock leads database time. Their final checks judge the observation at the
  later of database time and its stamps, admitting a lead of up to 5 seconds,
  the same bound the observation itself enforces; its deadline is still
  judged no earlier than database time.

- Add `credentialauthority.Repository.ObserveCredentialEpoch` and
  `RequireCredentialEpoch`: an organization's state and credential epoch in
  any lifecycle state, with a same-Work FOR SHARE fence, so credential owners
  can durably retire credentials of archived or deleted organizations.

- Accept `MemberRolesUpdateOperationRequest.ReplaceTeams` in
  `OperationService.UpdateMemberRoles`: the member ends up in exactly the
  listed existing teams at its epoch, in the same original command.

- Add `ContributorConfig.MemberRoles`, `OperationService.UpdateMemberRoles` and
  `Service.PrepareUpdateMemberRoles`: member.update that replaces the member's
  direct custom roles with an explicit set in the same original command. A
  set-only update keeps the member epoch and advances only the authorization
  version; a static-role change starts a new epoch, which ends team, provider
  and directory grants.

- Accept an optional application clock in `Config.Clock` and
  `credentialauthority.NewRepositoryWithClock`. The repository stamps
  credential-authority observations with it and uses it for every freshness
  check before the database fence; nil keeps the system clock. The
  directory membership constructors, which have no repository, keep the
  system clock. Database fences still check database time, and an
  observation is refused when the clock leads database time by more than
  five seconds.

- Admit only the distinct selected SCIM Group-add preparation to exact mapped
  source observation in its original Apply/final-check Work. Keep User/dry-run
  profiles separate; this adds no grant writer or query.

- Expose the exact registered SCIM Group reconciliation observation through
  existing directory-team membership attribution and organization Work.
  Preserve local grants and the separate User observation profile.

- Expose a distinct SP-initiated SAML JIT membership adapter using the
  published original-Work creation receipt and existing ordinary-member owner.

- Persist the opt-in ordinary team scalar field profile through the existing
  original-key create/update/read owners and same native Work, with a forward
  side-table migration, exact selected framing and unchanged raw behavior.

- Add explicitly selected [OAuth2 provider-role snapshot persistence](provider_role_snapshot.md)
  in the original callback Work, reusing existing grant/member/source owners.
  Optional forward schema retains distinct evidence without reinterpreting
  issuer time or changing legacy writer bytes and permissions.

- Expose selected typed organization create and update through the existing
  original-key operation owner and recovery contract. Keep legacy framing and
  the separate guarded typed-field read unchanged.

- Persist the opt-in ordinary organization scalar field profile through the
  original create/update/get owners, with a forward side-table migration,
  exact selected command framing and unchanged raw behavior.

- Expose a distinct OAuth2 JIT membership participant using the published
  original-Work creation receipt and existing ordinary membership owner.

- Expose a distinct OAuth2 account-fenced adapter for the existing provider
  role-grant replacement owner. Live callback composition remains opt-in
  downstream work.

- Expose the selected current-member role display through the existing
  native graph and distinct display policy action.

- Add exact native recipient invitation metadata selection using the existing
  verified-identifier reader, safe projection and installed invitation primary
  key. Preserve owner-only metadata and legacy recipient paging.

- Read selected static/dynamic role provenance through the original native
  manager/scoped-authority owner, without new role storage or SQL. Static-only
  deployments do not require dynamic-role history; raw role paging is unchanged.

- Expose bounded unfiltered member directory pages through the existing native
  membership and policy authority, without changing legacy raw reads.

- Expose scoped own-team pages through the original native current-membership
  reader and unchanged SQL, retaining false manager bypass and raw 100-row APIs.

- Expose selected scoped team directory pages through the original native
  manager/current-authority reader and unchanged SQL, retaining raw 100-row APIs.

- Read selected 200-row scoped team rosters through the original native
  authority owner, without widening the legacy raw repository's 100-row limit.

- Apply optional member UserID substring search before the native keyset limit,
  without reading names, email addresses or other identity attributes.

- Apply optional invitation lifecycle-state predicates at the trusted page
  cutoff before the native keyset limit, without terminalizing naturally
  expired rows or changing unfiltered reads.

- Select native SSO domain proof consumption inside the original Organization
  proof Work. The existing operation service prepares and restores the original
  keyed request through its existing encrypted custody; matching historical keys
  recover without a new observation, proof writer or request journal.

- Fence SSO domain-challenge issuance against the current requested organization
  claim and its ownership version on the original native Work.

- Expose the authenticated session's selected active membership through the
  native service and operation facade, rechecking current session authority.

- Expose the existing manager-only, cursor-paginated team list through
  `OperationService.ListTeams`, alongside its team mutations and membership reads.
  Current native session, organization membership and authorization remain required.

- Add native membership-only managed SCIM reconciliation for one exact inactive
  or deleted User source contribution. Preserve local and other-source grants,
  identity state and SCIM projections; retain original human authority and
  parent/child recovery custody. Install the additive effect-scope migration
  before selecting the writer; no HTTP route or Bulk behavior is enabled.

- Require the go-identity postgres and risk/postgres versions that fix two
  intermittent failures: a losing same-key operation's recovery could report
  unavailable instead of the original's outcome, and durable risk counters
  could reject fresh signin and reauthentication commands when the database
  clock trailed the application clock.

- Export and restore bounded, versioned member-inventory continuations through
  trusted sealed generation custody. Require the exact source scope and parent
  key; reject missing checkpoint state without changing pager or grant authority.

- Continue original SSO directory admission across an anchored, ordered chain
  of authenticated User and team-role child effects. Preserve original freshness
  and credentials; reject managed SCIM evidence and unrelated owner changes.

- Decode nullable Directory source activity through the original privacy
  Work's supported text destination. Preserve absent, withdrawn and stale-role
  rejection semantics without expanding the kernel's scan permissions.

- Select a bounded organization subject export alongside its exact native
  Directory contributor. Require both in the original staged export; keep
  standalone organization role checks unchanged.

- Add an opt-in bounded privacy projection of retained native directory team
  source memberships and exact role selections. Require tracked-user cuts and
  reject stale or inconclusive source data; leave default composition unchanged.

- Add opt-in staged export of native organization metadata and retained
  static memberships at the saved tenant cut. Refuse stale or unqualified
  cuts and keep metadata reads bounded by the selected subject.

- Add optional native visibility tracking for organization metadata and
  retained static memberships. Advance the tenant cut transactionally
  without enabling or installing an export reader.

- Add an optional concurrent PostgreSQL index for all retained organization
  memberships by tenant and user. Existing readers and migration history remain
  unchanged.

- Page retained directory role inventory on role-only installations without
  requiring ordinary membership history storage. Preserve source, current
  generation and mapping scope across pages.

- Read retained directory team and member attribution in bounded keyset
  pages. Bind continuation to the current source, generation and mapping;
  keep the whole-inventory API and all mutation authority unchanged.

- Select or clear the current team preference of an explicitly supported
  password browser session. Keep original keyed recovery, current membership,
  and the original session lifetime unchanged.

- Compose exact native OTP and magic-link cookie readers for current
  organization and membership queries without enabling any mutations.

- Fence the exact original native team membership in the active-team
  participant's protected Work before committing a preference.

- Resolve an exact current native team membership for an authenticated
  subject's active-team preference. Reject ambiguous unscoped team IDs.

- Read exact managed SCIM directory membership attribution in the original
  dry-run transaction without changing membership or its source.

- Opt in to the native completed-MFA invitation reader using the existing
  invitation primary and exact session profile. Recipients can list their
  own pending invitations before becoming members.

- Pin current-self organization listing for the existing native passkey
  and social OAuth cookie readers.

- Consume the native completed password/MFA self-list in the standalone
  PostgreSQL module. Use its bounded existing organization list and cursor.

- Compose organization reads with only the native ordinary social OAuth
  session admission profile selected. No OAuth protocol dependency, new
  schema, alternate transport or mutation is added.

- Compose passkey-only organization Get and ListMembers with the existing
  native passkey session service and borrowed passkey owner authority. Current
  RP, credential mapping and known-empty factor checks remain native-owned;
  there is no new persistence, migration, fallback or mutation surface.

- Compose the read-only password/MFA organization reader through the existing
  selected session owner and current primary membership repository. No new
  persistence, migration, single-factor fallback or mutation surface is added.

- Opt new original directory-team commands into exact last authenticated
  member-write provenance without changing existing grant identity, field bytes,
  role semantics or legacy replay. An optional forward empty-table migration
  precedes enablement. Separate bounded inventory exposes evidence only at its
  exact parent/member versions; old or role-only advancing writes invalidate it.
  This evidence is not unique-origin, effective-grant or removal authority.

- Observe a bounded, complete retained team-parent inventory for an exact live
  directory source and selected connection in one primary snapshot. Preserve
  inactive and stale-incarnation parents and optional exact historical role
  attribution; deny stale sources and expose no prefix on overflow. This read
  neither admits callers nor authorizes reconciliation or deprovisioning.

- Record and recover the exact committed organization successor of an advancing
  managed SCIM User PATCH deactivation. Install the optional forward constraint
  expansion after DELETE and Replace before enabling recording; unchanged and
  ordinary PATCH receipts without withdrawal effects cannot resume authority.
  Existing operation profiles, history, credentials and deadlines are preserved.

- Record and recover the exact committed organization successor of a managed
  SCIM User Replace withdrawal. Install an optional forward constraint
  expansion before enabling the writer; existing DELETE and SSO effects and
  their recovery remain unchanged.

- Add a distinct original-Work membership withdrawal for standalone managed
  SCIM User Replace with explicit deactivation. Preserve local and other-source
  membership, original receipt replay and atomic rollback. PATCH and DELETE
  commitments and the DELETE-only Bulk successor profile remain unchanged.

- Record exact managed SCIM User DELETE organization-version successors in the
  original Work and recover a bounded, original-version-anchored child chain
  after restart without renewing its deadline or credential epoch. A separate
  forward constraint expansion preserves existing SSO effects and writers.

- Return an unauthenticated selected session after committed organization
  membership removal. Cached admission still expires at its original cutoff.

- Enable the opt-in PostgreSQL organization directory importer. Canonical
  creation uses the normal human-owner operation in the original command
  transaction. Source-only updates preserve the local version and authority,
  and a retired source stays retired after a separate local restore.

- Add opt-in forward-only storage for canonical organization directory
  mappings. It binds a source key to one same-tenant organization, preserves
  tombstones, and does not backfill or change existing organization authority.

- Expose the native organization credential authority in
  `postgres/credentialauthority` without importing password workflows. The
  existing repository delegates to the same primary observations and Work
  fences, preserving stored state, original deadlines and caller authority.

- Use the session adapter's verified password and single-factor check during
  organization selection recovery so both published proof versions work.

- Carry an existing role projection onto a repository without changing the
  receiving repository's PostgreSQL authority or timeouts.

- Confirm a cache epoch advance against the repository's own selected
  role projection and original PostgreSQL owner observation.
- Expose the participating store's stable projection identity for its exact
  tenant and organization, without extending reader-only store requirements.

- Optionally reuse authenticated direct+provider role snapshots for one
  organization while retaining current PostgreSQL authority checks.

- Withdraw one exact managed directory source under retained policy while
  another current source remains. Keep membership and scoped epochs intact.

- Require exact empty team and membership inventory under native SSO Work
  before directory settlement. Missing write guards or invalid indexes deny.

- Add an optional bounded active directory-grant inventory for a permanently
  deleted provider. Fence late grant writes while preserving exact retirement
  and retained history. The observation alone cannot acknowledge cleanup.

- Remove ordinary membership when its last exact managed directory grant is
  retired in native SSO provider-deletion Work and the retained SCIM policy
  allows removal. Invalidate scoped organization access without disabling the
  global user or changing other memberships.

- Retire an exact provider directory membership contribution when the existing
  membership can be preserved. Verify an independent active provider for a
  current ordinary member and leave sole-source deprovisioning pending.

- Retire one exact directory team grant in native SSO provider-deletion Work.
  Make its linked role ineligible without changing local grants or deleting
  source history.

- Read the committed provider deletion tombstone by exact source to deny
  downstream activity before per-credential retirement completes.

- Add optional immutable exact-command proof to provider role-link retirement,
  atomically retained with each bounded batch in borrowed Work. Separate owned
  receipt/current-checkpoint reads and native RecoveryWork evidence preserve
  original command scope after later batches; advanced progress without exact
  proof remains unknown. A forward-only empty-table migration adds append-only
  guards without backfilling old exhaustion or changing the existing entry point.

- Retire at most 64 exact provider-derived role links per borrowed native Work
  after permanent provider deletion admission. Retain historical grants with an
  irreversible cascade marker and atomic ordered checkpoint; preserve local
  roles, memberships and independent domain claims. Forward-only optional
  migrations add guards and a concurrent provider-leading inventory index.
  This does not acknowledge the organization consumer or delete history.

- Add a provider deletion authority fence for the original SSO command. The
  optional source projection retires the exact provider generation and advances
  its owning organization's version once in the same transaction. An older
  writer cannot reopen the source. This is not a cleanup acknowledgement.

- Add a same-Work active-membership read for an authenticated tenant/user,
  excluding inactive organizations and rejecting more than 64 matches without
  returning a prefix. The caller owns tenant serialization and SSO policy;
  existing membership indexes suffice and no schema or authority owner is added.

- Allow the original advancing managed SCIM User PATCH deactivation Work to
  withdraw its exact directory membership source. Its field commitment is
  distinct from UserDelete; no schema, global status or other source changes.

- Withdraw an exact current-incarnation membership source inside the original
  managed SCIM UserDelete Work. Locked absent/retired no-ops preserve local,
  replaced and other-source grants; the independent SCIM projection lifecycle
  and original authority deadline remain bound. Existing SSO profiles, schema
  and global identity status are unchanged.

- Observe exact retained directory team-role attribution even when the recorded
  role, source grant or binding is no longer current. The read grants no access.

- Observe exact directory membership attribution and current owner versions
  without altering local or other-source membership.

- Record the exact organization transition of a directory team role inside
  its original Work. Verify mixed User and role prefixes before new effects.

- Verify the ordered retained organization transitions of an original
  directory User prefix against current owner authority after a restart.
  Missing or noncontiguous effects cannot authorize continuation.

- Offer an opt-in durable directory User organization successor in the
  original Work. Recover its exact version from committed effect evidence
  without extending the original owner observation's validity.

- Expose exact directory team scope record identity without constructing an
  update, preserving existing v1 source hashes. Add a bounded primary read of
  an active native team custom-role binding for an existing nondeleted team.
  Neither API grants caller or source authority; original-Work fences remain.

- Add a pure directory team-role update comparison for the caller's exact
  source and original grant or withdrawal direction. Zero updates never match;
  current source authority and command digests remain unchanged.

- Opt into exact directory Group eligibility for an existing team-role
  binding. Persist it with the original Group command and recheck current
  source authority before evaluating permission. Legacy and local team
  memberships do not change.

- Expose exact directory-membership source record identity without a current
  contribution, allowing original-command recovery after last-source withdrawal.
  Updates retain their existing case-sensitive digest format. The identity is
  not authority or an original receipt; no schema or journal is added.

- Grant and withdraw ordinary organization membership from exact directory
  User contributions. The last source removal advances organization and
  member authority without changing the global identity. Unattributed and
  other-source access is preserved.

- Add opt-in team membership contributions attributed to an exact directory
  source. Apply and verify each change inside its original SSO child command.
  Withdrawals retain provenance and leave local memberships and roles intact.

- Allow the native SP SAML callback to replace only its own provider role
  grants in the original transaction, with an exact linked-account namespace
  check. OIDC and application-owned assignments are unchanged.

- Add ordinary membership for a user newly created by the same enterprise
  OIDC callback. Reuse existing membership limits, authorization and counters;
  a pre-existing user or removed membership cannot enter through this API.

- Add an opt-in effective permission read profile for independently owned
  provider role grants. Exact provider generation, mapping, and active
  membership fence those grants alongside independent direct and team grants.
  An explicit update applies within the original federated session transaction;
  a separate lifecycle projector records whether a provider can grant roles.
  Binding changes advance the organization policy revision. Existing readers
  and direct or team role writers remain unchanged.

- Add trusted native `Repository.ResolveDomainProof` for an exact canonical
  domain and tenant, using existing globally unique requested claims and exact
  current proof history. Uncached primary reads deny foreign, inactive,
  withdrawn, retired, revoked and expired authority without enumeration. The
  detached organization-owned proof still requires exact current acceptance;
  no migration, public discovery, provider routing or login authority is added.

- Add optional active organization credential authority reads and current-Work
  fences without borrowing a key creator's identity. An additive, forward-only
  migration separates credential revocation from policy/member epochs and fences
  older archive/delete writers; restoration cannot revive an old credential
  epoch. Existing member-only profiles do not require the migration. Consumers
  still own credential authentication and permission decisions.

- Add opt-in exact-session active organization set/get/switch/clear for genuine
  single-factor password bearer sessions, retaining current membership and
  organization policy authority. Selection, protected audit and lifecycle effects
  commit together without touching sibling sessions, family authority or original
  authentication/lifetime. Install the session owner's additive selection
  migration and compose its selected native reader with this repository.
  Original-key recovery is metadata-only and currently authorized; it cannot
  renew a deadline or restore an earlier choice. Cookie/MFA/passkey selection
  remains denied. Selected policies requiring signals beyond native velocity
  fail closed at composition; unselected factories remain unchanged. No
  HTTP/Reference selection surface is enabled.

- Add original-key team custom-role assignment and natural exact-binding
  revocation through `OperationService`, retaining native role/team epochs,
  compatible membership, current authority, atomic audit/outbox and original
  receipts. New assignments, organization readmission and terminal team identity
  cannot be reached or revived by stale intent. Select optional
  `TeamRoleBindingRevokeOperationLookupMigrationSource` before natural revocation
  in a bounded write-blocking maintenance window. Team-only nullable effect
  selectors do not alias direct history or backfill legacy authority; explicit
  writers and keyed assignment remain compatible without them. Actual role/query
  authority applies without unrelated organization reads. No HTTP/Reference or
  whole-M23 profile is enabled.

- Add original-key direct custom-role assignment and natural exact-binding
  revocation through `OperationService`, preserving native membership, scoped
  authority, effective permissions, atomic audit/outbox and original receipts.
  New assignments or membership admissions cannot be reached by old revocations.
  Select optional `RoleBindingRevokeOperationLookupMigrationSource` before
  natural revocation in a bounded write-blocking maintenance window; legacy
  effects are not backfilled and raw writers/keyed assignment remain compatible
  without it. Actual role-action/query policy and final admission fences apply
  without unrelated organization-read authority. Team-binding facades and
  HTTP/Reference remain outside this profile.

- Require actual original outcome-query authorization before classifying changed
  natural role/team-delete or team-member-removal selectors. Revalidate the same
  original native session, membership and scoped authority after final terminal
  or binding reads, so delayed IO and policy callbacks cannot disclose history
  after withdrawal or expiry. Raw explicit APIs and migration bytes are unchanged.

- Add original-key custom-role create/update, exact current role reads and
  effective permission checks through `OperationService`, using the real native
  catalog, role/binding, policy-epoch and deny-precedence owners. Ordered intent
  is frozen before callbacks; matching retries disclose only original outcomes.
  Natural exact-version role deletion requires optional
  `DynamicRoleDeleteOperationLookupMigrationSource` in a bounded write-blocking
  maintenance window. Nullable selectors extend existing atomic effects without
  backfilling legacy authority; explicit raw writers remain compatible without
  it. Facade recovery uses actual role-write/query authority without general
  organization-read; raw legacy recovery remains unchanged. Retired IDs and
  retained bindings never revive. No assignment facade or HTTP/Reference route
  is enabled.

- Add original-key team rename, current exact team reading and natural terminal
  deletion through `OperationService`, retaining native epoch, identity-retirement,
  membership, audit/outbox and original-recovery ownership. Rename preserves
  bindings; deletion never revives an ID or retained membership. Select the
  existing lifecycle migration/profile and optional
  `TeamDeleteOperationLookupMigrationSource` before natural deletion, in a bounded
  write-blocking maintenance window. Legacy effects stay uncorrelated and raw
  explicit commands remain compatible without that optional schema. Team facade
  recovery, including `CreateTeam`, uses actual team-write/query permissions
  without general organization-read permission; raw legacy recovery is unchanged.
  No HTTP/Reference or dynamic-role feature is enabled.

- Add original-key team-member admission, natural exact-binding removal and
  current own-team/member reads through `OperationService`, using the existing
  native team/authority/audit/outbox owners. Matching retries recover original
  receipts, not renewed execution; organization readmission cannot revive old
  team bindings. Enable optional `TeamMemberOperationLookupMigrationSource`
  before natural removal in a bounded write-blocking maintenance window. It
  retains nullable exact selectors on existing effects without backfilling
  legacy authority; raw explicit team APIs remain compatible without it.
  Actual team-write and outcome-query policy apply without an additional
  organization-read grant; legacy raw recovery policy is unchanged. No HTTP
  route or Reference feature is enabled.

- Add original-key `OperationService.CreateTeam` over the existing native team
  owner. The chosen canonical team ID, exact organization version and bounded
  name remain fixed; creation adds no members. Matching retries classify only
  the original command under current manager/session authority, while changed
  intent conflicts and unknown outcomes never execute again. Existing team
  limits, atomic organization-epoch/audit/outbox effects and explicit APIs remain
  unchanged. Use the existing request-key/preparation migrations; no new journal,
  migration or HTTP route is introduced.

- Add natural-repeat `InvitationService.Expire` for exact invitation/organization
  versions and the existing registered reason allowlist, with internally owned
  command identity. Matching repeats recover only actual original receipts under
  current original-manager/session authority; changed reason/epoch conflicts and
  unknown outcomes never execute again. Install the optional additive
  `InvitationExpireOperationMigrationSource` first for nullable atomic correlation
  and a partial unique existing-effect index, using a bounded write-blocking
  operator window. Legacy effects are not backfilled; raw explicit expiry remains
  compatible without this migration. No new journal or HTTP route is enabled.

- Add original-key `OperationService.OwnerTransfer` over the existing native
  owner-transfer and password-proof workflow. Exact organization and both
  membership versions, current owner/session/factor authority and protected
  role/authority/audit/outbox effects remain native. Matching retries classify
  only the original command under current disclosure policy, including the
  former owner while still a member; changed intent conflicts and unknown
  outcomes never create another execution. Existing preparation/recovery APIs
  and migrations remain unchanged; no HTTP route is enabled.

- Add natural-repeat authenticated self-leave through `OperationService`, using
  internally allocated commands and the existing protected leave transition.
  Matching repeats recover actual original metadata after departure under
  current verified-self and explicit disclosure policy, never inferred success
  from absence or automatic unknown replay. Old intent conflicts with active
  readmission; explicit full-binding history remains recoverable without a new
  membership grant. Legacy `Service.Recover` keeps its membership requirement.
  Install one additive `LeaveOperationLookupMigrationSource` or transactional
  variant before activation, using a later version or independent namespace;
  the transactional index build needs a bounded write-blocking operator window.

- Expose existing current-user organization listing through `OperationService`
  without request-key admission or organization allocation. Explicit page limits,
  scope-bound continuations, current membership/authority and policy filtering
  remain owned by the existing source; no query or listing semantics change.

- Add current-session advisory slug availability through both native service
  and primary tenant-local occupancy reader, without membership requirements or
  organization metadata. Archived rows still occupy their slug; other tenants
  do not collide. Policy/session/source withdrawal and outages fail closed;
  the read never reserves a candidate or replaces create/update uniqueness.
  Existing migrations and transaction ownership are unchanged.

- Add initiating natural-repeat `InvitationService.Reject` with owner-allocated
  commands and exact original rejection metadata under current verified intended
  recipient/session authority. No key, caller command ID, proof, membership or
  manager/Get permission is required. Select the independent additive
  `InvitationRejectOperationMigrationSource` for nullable original-epoch
  correlation and a bounded existing-effect index; its transactional build needs
  a bounded operator window. Legacy effects fail closed instead of inventing
  historical matches, while raw explicit rejection remains compatible without
  this optional migration. No new journal or HTTP route is introduced.

- Add initiating natural-repeat `InvitationService.Cancel` with owner-allocated
  commands and exact original cancellation metadata under current manager and
  session authority. No key, caller command ID or recipient proof is required;
  recipient withdrawal does not prevent revocation. Select the additive
  `InvitationCancelOperationMigrationSource` first for nullable original-epoch
  correlation and a bounded existing-effect index; its transactional build needs
  a bounded operator window. Legacy effects fail closed rather than inventing
  historical matches, while raw explicit cancellation remains compatible without
  this optional migration. No new journal or HTTP route is introduced.

- Add original-key `InvitationOperationService.Resend` over the existing native
  resend, capability and delivery owners. Matching retries reconcile only the
  original transition and authorized original delivery state, including after
  later resends; changed intent/configuration conflicts. The existing recipient,
  role and exclusive deadline are preserved without another proof or delivery.
  A late delivery-status failure retains the known command outcome with no
  invented delivery observation. Existing Send framing and native resend result
  types remain unchanged; no new migration or HTTP route is introduced.

- Add original-key `OperationService.Archive` and `Restore` through the existing
  selected native password action-primary and lifecycle owners. Complete proof,
  intent and lifecycle policy changes conflict; matching retries disclose only
  the original outcome under current owner/session authority without renewing
  proof, rate or command facts. Restore preserves terminal child denials. The
  existing lifecycle and request-key migrations and matching action-primary
  sources are required; no new journal, migration or HTTP route is introduced.

- Add explicit transactional variants of the operation-lookup and invitation
  recipient-page index migrations for atomic migration-command composition.
  They retain exact index semantics with distinct names/checksums; existing
  concurrent migrations are unchanged. Select one variant before installation,
  never replace installed history. Transactional builds block table writes and
  require a bounded operator maintenance window and configured timeouts.

- Isolate existing genuine Reference/HTTP consumers in the nested test-only
  `postgres/consumer` module, preserving their entrypoints, assertions and native
  fixture coverage. Remove test-only Reference/HTTP dependencies from the native
  production module so Reference can compose this adapter without a reverse
  module edge. Production APIs, transaction ownership and behavior are unchanged.

- Add `InvitationService.PrepareAcceptance` returning an opaque two-phase handle
  over the exact existing native preparation and authenticated original rate
  facts. Transports can finish native/rate admission before handler middleware,
  then execute only that same preparation. Handles are redacted,
  non-serializable, serial-use and own no resource or detached work. Existing
  callback `Accept` delegates compatibly; original recovery and native final
  authority/expiry/one-use fences are unchanged. No journal or migration is added.

- Add neutral once-only `InvitationService.Accept` with a synchronous additional
  admission callback over authenticated original challenge ID/lifetime before
  execution of the exact native preparation. Callback denial cannot consume or
  execute, and callback errors retain transport classification. Add
  `RecoverAccept` for full original binding/organization plus current recipient
  authentication, preserving existing outcome and expiry semantics. No request
  key, command allocation, journal, migration or HTTP recovery route is added;
  explicit preparation/execution/recovery APIs remain unchanged.

- Add keyed `OperationService.UpdateMember` for exact-version static member-role
  changes, including owner transitions, through existing native admission,
  last-owner, scoped authority, protected-risk and atomic effect owners. Matching
  retries retain original metadata under current disclosure authority, including
  legitimate self-demotion history; changed intent/configuration conflicts and
  mapping-only absence remains Unknown. Select member-update request admission;
  no additional migration, ownership-transfer proof profile or HTTP route is
  introduced. Existing explicit preparation and recovery contracts are unchanged.

- Recheck primary session, organization and owner/recipient admission after
  legacy invitation send/accept recovery-policy callbacks, withholding historical
  metadata after a late withdrawal. Unjoined recipients can still recover their
  original failed acceptance; outcomes, expiry and proof custody are unchanged.

- Add opt-in `InvitationOperationService.Send` for original-key invitation send
  without caller-allocated IDs. Reuse native invitation, risk, capability,
  encrypted-delivery and lifecycle owners; matching retries recover only original
  metadata under current owner/session and exact verified-recipient authority.
  Changed request, expiry or delivery intent conflicts, and retries never renew
  preparation or redisclose proof. Existing explicit send/accept APIs are unchanged.
  Install the published kernel's optional `RequestKeyExpiryMigrationSource` before
  selection: an unclaimed mapped original remains Unknown until its authenticated
  original deadline, then may receive an irreversible global-ID refusal and
  metadata-only NotCommitted. Existing live claims retain sole journal recovery;
  generic recovery privacy remains unchanged. Retain original configuration/keys.

- Add keyed `OperationService.Update` for bounded name/slug replacement at an
  exact organization version, using existing native metadata, protected-risk,
  audit, lifecycle and journal owners. Matching retries retain the original
  command under current disclosure authority; changed intent conflicts and
  mapping-only recovery remains Unknown. Select Update in the actual request
  admission policy; no additional migration or HTTP route is introduced, and
  existing `UpdateRequest`/`PrepareUpdate` APIs are unchanged.

- Document and exercise optional published bearer-only organization HTTP
  composition against the actual native owner and PostgreSQL atomic admission,
  including original-command retries and current-session denial. HTTP routes
  remain explicitly selected; native production code does not import the leaf.

- Add opt-in direct keyed create/member admission and non-keyed repeat removal
  on the existing native owner, with original encrypted correlation, current
  recovery authority and last-owner protection. Existing preparation APIs are
  unchanged. Install the later concurrent `OperationLookupMigrationSource` and
  identity request-key/preparation migrations before selecting the facade;
  retain configured custody keys. Explicit native mapped-original recovery
  preserves Unknown when no journal exists without weakening ordinary generic
  recovery privacy, fabricating success or creating a replacement command.

- Add authenticated native domain-evidence apply/current-read/exact-recovery
  through the existing coordinator, with protected audit/outbox atomicity,
  original-expiry fences and immutable proof history. Install
  `DomainEvidenceMigrationSource` after domain claims, configure matching bounded
  evidence policy and a trusted keyed observer source, and use risk's privileged
  evidence apply/revoke classifications. Archive/restore cannot resurrect proof;
  downstream SSO protocol and routing integration remain separate work.

- Add native archive/restore through the existing coordinator with atomic
  organization state/policy epochs, real signed-proof consumption and protected
  effects. Apply `LifecycleMigrationSource` after installed organization and
  complete invitation migrations; select matching lifecycle config and distinct
  archive/restore password primary sources. Naturally expired pending invites
  cancel at actual database time; restoration never rewrites terminal children.

- Add opt-in team-role bindings through the existing role actions/coordinator.
  Install `TeamRoleBindingMigrationSource` after dynamic roles and terminal team
  lifecycle before selecting `DynamicRoles.TeamBindingsVersion: 1` on both
  core and contributor. Bindings, team/policy epochs and protected effects commit
  atomically; current compatible members inherit direct-plus-team deny precedence.

- Require current manager/session authority for terminal custom-role mutation
  replay and expose scoped exact binding discovery for fresh native clients.
  Revoke/reassignment no longer requires retained application version history.

- Add opt-in durable custom-role CRUD, direct member assignment/revocation and
  current primary permission checks using the existing authorization engine.
  Install `DynamicRoleMigrationSource` before enabling identical `DynamicRoles`
  policies in core/contributor configuration; the risk owner must classify
  role assignment/revocation as privileged mutations. Role changes, policy
  epochs, scoped binding authority, protected audit and lifecycle effects share
  the existing coordinator transaction and original-command recovery.

- Add opt-in native domain reserve/current-get/withdraw custody with global
  cross-tenant active-name uniqueness, retained immutable tombstones and atomic
  organization epoch, protected audit, lifecycle and original-command recovery.
  Install `DomainClaimMigrationSource` and use a risk supplier with explicit
  privileged reserve/withdraw classifications before enabling `DomainConfig`.
  This profile does not establish domain ownership or SSO routing authority.

- Add current owner/administrator invitation resend with atomic predecessor
  supersession, one successor grant/encrypted delivery and unchanged recipient,
  member role and deadline. Install `InvitationResendMigrationSource` after
  expiry before selecting resend. `ExecuteResend`/`RecoverResend` expose only
  the original command's bounded delivery metadata, retaining known committed
  receipts if a later metadata read fails; retries/recovery never reissue.

- Add native static member-role updates with atomic organization/member/scoped
  authority versions, canonical protected audit/lifecycle and exact recovery.
  Existing schemas suffice. Self-demotion history requires current membership
  and policy; other-target history still requires current management authority.

- Add native explicit invitation expiry, atomic canonical audit/event and
  reason custody, acceptance exclusion and original-command recovery. Install
  InvitationExpiryMigrationSource after rejection and use the risk owner's
  privileged expiry profile before enabling it; unsupported risk profiles deny.

- Add native recipient invitation rejection with atomic terminal version,
  canonical audit/outbox effects and proof-free original-command recovery.
  Install InvitationRejectionMigrationSource after the cancellation migration
  before enabling rejection; older binaries fail closed on rejected metadata.

- Add genuine current-recipient invitation listing without organization
  membership, with lifecycle-complete safe pages and late session/directory
  revalidation. Install the additive concurrent recipient-index migration before
  selecting the read; prior schemas and invitation mutation framing are unchanged.

- Add native pending invitation cancellation with required canonical audit and
  lifecycle effects, accept/cancel exclusion and current-authority metadata
  recovery. Install the additive InvitationCancellationMigrationSource after
  existing migrations; historical migration bytes and issuer custody are unchanged.

- Add current-subject organization listing through primary membership/scoped
  authority owners and existing indexes. Initial policy denials are omitted;
  late withdrawal, authority errors and scan-cap violations disclose no page.
  Existing schema and mutation APIs remain unchanged.

- Add native self-leave through the existing coordinator, atomic membership
  tombstone/scoped authority and organization policy epochs with protected
  removal audit/outbox effects. Existing schemas suffice; readmission cannot
  revive old team bindings or repeat the historical departure.

- Add ownership transfer through the existing coordinator, conserving the
  owner count and atomically advancing both memberships, scoped authorities,
  organization policy epoch and protected audit/lifecycle effects. Exact
  metadata-only recovery remains available to the current former-owner member.

- Require independently known-empty current actor and target MFA generations
  for the selected single-factor ownership transfer, fenced through final
  commit even when first factor activation leaves an existing SFA session valid.

- Add optional native team get/update/delete through the existing coordinator.
  Install TeamLifecycleMigrationSource before LifecycleVersion 1 activation;
  live-row deletion denies former bindings without per-member fan-out, preserves
  terminal identity/recovery and rejects old-writer ID resurrection.

- Revalidate actual session, organization/member role and policy/scoped authority
  after recovery-policy callbacks before disclosing retained outcomes, including
  the shared organization metadata-update recovery path.

- Add native optional teams and membership through the existing coordinator,
  with explicit startup quotas, current session/member authority, policy and
  scoped authorization epochs, protected audit/lifecycle effects and exact
  outcome recovery. Install the additive TeamMigrationSource before enabling
  teams; zero configuration preserves existing operations and registrations.

- Add native organization name/slug updates through the existing coordinator,
  with current owner/administrator authority, tenant-unique slugs, expected
  versions, atomic protected audit/lifecycle effects and exact-command recovery.
  The existing schema suffices; membership and global authority are unchanged.

- Add native owner-send and existing verified-recipient acceptance through the
  sole identity Coordinator, shared one-use capability and encrypted delivery
  owners. Acceptance atomically updates membership/scoped authority and emits
  separate invitation and actual-membership lifecycle events.
- Add persistable safe invitation recovery with current genuine authentication,
  including new-service recovery after a lost commit acknowledgement. Metadata
  never returns proof custody; definitive failed acceptance terminal-releases
  the original grant rather than making it reusable under a new command.
- Preserve original send organization correlation in the shared immutable
  preparation declaration so interrupted sends recover before a domain row
  exists, without treating caller-supplied organization IDs as authority.
- Add an additive private issuer-identity migration; legacy read-only invitation
  rows remain NULL and cannot accept inferred custody. Native construction now
  requires explicit independent delivery-status authorization configuration.
- Add a forward-only invitation persistence migration for exact recipient,
  organization, member-only grant, lifecycle and durable delivery-effect fences;
  preserve the original installed membership migration unchanged.
- Add owner-only invitation metadata reads through real current delivery status
  authorization and verified recipient preparation through the identity owner.
  These read/persistence prerequisites do not themselves issue or consume links.
- Add experimental native PostgreSQL create/read and membership admission,
  listing/removal through existing identity Coordinator, counters, audit,
  lifecycle outbox and scoped authorization owners.
- Add tenant-serialized cardinality/last-owner protection, durable tombstones,
  exact-scope recovery and explicit ambiguous outcomes.
- Classify protected quota and last-owner rejections as authorization denials
  in caller outcomes, retained command results and audit, not dependency failures.

Install native owner migrations plus the organization source before use. Only
the explicit-ID uncached password/bearer profile is selected; later organization
features and full identity-platform qualification remain pending.
