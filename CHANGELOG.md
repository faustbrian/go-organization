# Changelog

## Unreleased

- Owner actions accept security-key step-up proofs. Archive, restore,
  owner transfer and deletion admit a multi-factor `security-key` proof
  whose purpose is the action, from any completed password/MFA session, as
  they admit TOTP and OTP proofs; the postgres security-key primaries
  verify and consume it. Recovery-code proofs stay refused.

- Deletion accepts OTP step-up proofs. `DeletionPreparer` admits any
  completed password/MFA session (TOTP, OTP or security key, with
  `MFAPassword`) with a TOTP or OTP delete step-up, as archive and restore
  do. Before, deletion was TOTP-only.

- A completed password/MFA session (TOTP, OTP or security key, with
  `MFAPassword`) may present a TOTP or an OTP step-up proof for archive,
  restore, owner transfer and deletion; the proof's kind selects the native
  profile.

- `DeletionPreparer` admits a completed password/TOTP session's delete-bound
  TOTP step-up (multi-factor, purpose `identity.organization.delete`) when
  `MFAPassword` is selected, using the same owner action proof rule as
  archive and restore. A single-factor password session still proves
  deletion with a password proof.

- `Config.MFAPassword` authenticates password sessions completed with OTP
  or a security key, beside TOTP; recovery-code sessions stay denied.
  Owner transfer, archive and restore take a TOTP or OTP step-up proof
  from any such session, and so does delete (see above).

- `Config.Passkey` authenticates passkey sessions and completed
  passkey/TOTP sessions for membership and invitation operations; the native
  adapter fences their passkey mapping and factor generation in Work. Team
  selection, active organization selection, owner transfer and lifecycle
  still refuse passkey sessions.

- Add `DeletionWaiverPreparer` and `DeletionWaiverOperation`, the privacy
  administrator's waiver of an external consumer's unsupported external
  delete. It reuses the legal-hold profile's membership-free, tenant-bound
  actor and requires `Update` on `DeletionWaiverResource`. Only a consumer
  in `OrganizationDeletionExternalConsumers` whose latest acknowledgement of
  the unclosed deletion is exactly the named `limited` /
  `external-operation-unsupported` one is eligible; rejection, outage and
  unknown outcomes never are.

- Breaking: a deletion manifest names the organization owner and only the
  installed catalog consumers, frozen per cascade at admission, so a consumer
  installed later never blocks an older cascade. `DeletionConsumerContract`
  gains `External`, which exactly `OrganizationDeletionExternalConsumers`
  (sso and scim) carry: only their unsupported external deletes can be waived.
  The plan digest binds the flag, so plans retained earlier no longer open.
  `NewDeletionConsumerContract` sets it from the catalog.

- Add `DeletionClose`, the organization.deletion.close operation that closes
  an admitted deletion. It is the go-identity record-subject descriptor of a
  deployment service account: no session or user subject authorizes it, and
  its operation ID is the reconciler's exact authorization action on the
  organization resource. `DeletionClosedEvent` is its single lifecycle event
  for both the deleted and the held-archived outcome.

- With `Config.MFAPassword`, the active organization service also admits a
  completed password/TOTP session for selecting, clearing and reading the
  active organization and for active roles. OTP and recovery-code MFA
  sessions, passkey and OAuth sessions are still refused.

- With `Config.MFAPassword`, owner transfer and lifecycle accept a completed
  password/TOTP session's TOTP step-up proof, whose purpose is the action
  itself, beside the single-factor password proof.

- Add `RetainDeletionPlan`, the identity.organization.deletion-plan operation
  that retains the plan `Delete` cites. It has its own descriptor and
  request-key route, so one request key may serve a plan and its admission.

- `DeletionPlanObservation.Hold` replaces `LegalHold`: deletion preparation
  carries the organization's legal-hold record into `DeletionPreparationInput`,
  and the native owner refuses a placed hold (`ErrForbidden`) or an
  uninitialized one (new typed `ErrHoldUninitialized`) as audited terminal
  outcomes in its locked Work. `ErrHoldUninitialized` is a definite refusal,
  not an outage; the privacy administrator initializes the hold unheld, then
  deletion is retried.

- Organization legal holds are controlled by a configured membership-free,
  tenant-bound privacy administrator (`OrganizationHoldProfile.ActorID`). The
  hold read and preparation no longer require that actor to be a current
  owner or consult the ordinary organization update policy. Rotating the
  actor stops the previous administrator recovering its own earlier hold
  receipts (fail-closed, intended). `OrganizationHoldObservation` and
  `OrganizationHoldInput` drop their `Actor` and `OwnerCount` fields. v1 names
  a privacy-administrator authority for legal holds, never the organization's
  owners.

- Add `Config.MFAPassword`: the core Service then also authenticates
  completed password/TOTP sessions for operations. The native adapter must
  fence the session's factor in its protected Work. OTP and recovery-code
  MFA sessions, organization-scoped and passkey sessions stay denied.

- Add `PrepareUpdateMemberRolesAndTeams` and
  `MemberRolesUpdateOperationRequest.ReplaceTeams`/`TeamIDs`: a member role-set
  update that also replaces the member's complete set of up to 32 teams. It
  needs the AddTeamMember and RemoveTeamMember decisions as well.

- Add `PrepareUpdateMemberRoles` and `MemberRolesUpdateOperationRequest`:
  member.update with an explicit set of up to 31 direct custom roles that
  replaces the member's custom roles, under the distinct
  `organization-membership-roles` command schema. A set-only update keeps the
  member epoch and advances only the authorization version; a static-role
  change starts a new epoch, which ends team, provider and directory grants.
  Static-only updates are unchanged.

- Add explicit internal organization legal-hold preparation under the existing
  update operation with a distinct configured tenant/actor and legal-hold
  policy resource. Preserve unknown legacy state, monotonic hold/organization
  versions and stale-authority denial after release; native execution remains
  the original persistence owner's separate selected consumer.

- Add explicit read-only organization deletion-plan preparation with immutable
  original generation/digest, typed action-proof scope and the thirty-day
  reference restoration/tombstone profile. Preserve archive/restore and leave
  durable plan admission, execution and closure to the native owner.

- Add an explicit ordinary team-field command/read profile on existing team
  create/update/get authority, with exact versions and a separate typed
  projection. Preserve raw no-op conflicts, comparable snapshots and existing
  organization-field framing; native selected execution remains a consumer.

- Add typed organization-field create and update operation requests using the
  original request key and selected recovery descriptor. Preserve existing
  raw operation requests; native selected execution is a separate consumer.

- Add an optional immutable [OAuth2 provider-role snapshot time](docs/provider-role-snapshot-time.md)
  variant with explicit endpoint contract and policy, carried only by a distinct
  grant-set type that legacy native writers cannot accept. Preserve issuer
  semantics, encoding and ordered replacement without selecting new native
  persistence or granting role authority.

- Add the explicit organization-only scalar typed-field command/read profile,
  preserving comparable snapshots and legacy framing while binding selected
  schemas and field intent separately from ordinary metadata.

- Expose a bounded [current-member role display](docs/active-role-summary.md)
  retaining static provenance and exact resource/effect role statements.

- Select [exact current-recipient invitation metadata](invitation_get_mine.md)
  using the existing ListMine authority and projection. Owner-only Get and the
  existing list/cursor contracts are unchanged.

- Add immutable static/dynamic [role-directory provenance](role_directory.md)
  with current-manager policy admission and scoped continuations. Preserve the
  static Role enum, exact dynamic resource/effect statements and raw role APIs.

- Add opt-in [unfiltered scoped member paging](member_directory.md) with the
  cataloged 200-row bound and current member/policy continuations. Preserve raw
  empty-search100, existing searched200 and all legacy cookie read semantics.

- Add opt-in [scoped own-team paging](my_team_directory.md) with the cataloged
  200-row bound and current actor/binding-scoped continuations. Preserve raw
  `ListMyTeams`, literal imported TeamIDs and its 100-row ceiling.

- Add opt-in [scoped team directory paging](team_directory.md) with the cataloged
  200-row bound and current manager/authority-scoped continuations. Preserve raw
  `ListTeams` and its literal imported TeamIDs and 100-row ceiling.

- Add [scoped team roster pages](team_roster.md) with a 200-row bound and
  current authority/version-bound continuations, preserving raw team reads.

- Preserve legal imported invitation IDs during legacy pagination by separating
  status locators from raw IDs; retain already-returned selected v1 cursors.

- Select literal case-sensitive [member UserID search](member_search.md) before
  pagination, with query/scoped continuations and unchanged current membership
  and external policy admission. Empty search retains legacy paging.

- Add optional [invitation status selection](invitation_status.md) with natural
  expiry before keyset pagination and owner/filter-bound continuations. Empty
  filters retain legacy listing and no lifecycle mutation is performed.

- Read the exact session's active membership with `GetActiveMember`, its own
  policy action, explicit absence and current membership/lifecycle admission.

- Run CI with this repository's own `scripts/check.sh` and standard tools
  pinned in `tools/go.mod`: `go vet`, tests with the `integration` tag against
  a PostgreSQL service container, glippy, govulncheck and gitleaks. The
  repository no longer depends on go-library-tools; `.golib.yaml`,
  `modules.json`, `packages.json`, the Makefile and the cspell setup are
  removed.

- Select read-only organization and member queries for exact OTP or magic-link
  cookies. Preserve current membership, policy and the original session window.

- Define active-team select and clear requests with exact session scope,
  explicit native cookie/CSRF custody and original-command key.

- Let the selected completed password/MFA cookie recipient list their own
  invitations before joining an organization. Preserve the existing
  recipient policy and the original session observation deadline.

- Let the selected completed password/MFA cookie reader list the user's own
  teams through the existing bounded membership query and operation policy.
  Recheck the same cookie and factor without renewing original freshness.

- Let the selected social OAuth cookie reader list the user's organizations.
  Recheck the same session, linked credential and policy before returning a page.

- Let the selected passkey cookie reader list the user's organizations.
  Recheck the exact original session and authority before returning a page.

- Let a current completed password/MFA cookie list the authenticated user's
  organizations with the existing bounded cursor and policy filtering.
  Recheck the same session and factor before returning a page.

- Add opt-in organization Get and ListMembers for current ordinary social
  OAuth cookies. Keep exact provider credential and known-empty factor
  authority, current membership, scoped policy and original validity.

- Add a separate opt-in passkey-only cookie reader for organization Get and
  ListMembers. Preserve the native RP/mapping and known-empty factor fences,
  current membership/policy and original observation deadline. Password/MFA,
  legacy bearer reads, mutation and active selection remain unchanged.

- Add a separate opt-in completed password/MFA cookie reader for organization
  Get and ListMembers. Preserve exact native session/factor authority, current
  membership, operation policy and the original exclusive observation deadline.
  Legacy bearer reads, mutations and active selection remain unchanged.

- Add the canonical organization snapshot transition for directory imports.
  Keep the exact organization ID and source version; reject remaps, stale
  snapshots and resurrection of a terminal source mapping. This contract does
  not grant local ownership or membership.

- Consume authentication v3 proof and assurance contracts for owner transfer,
  lifecycle actions and active-organization sessions. Bearer credentials retain
  the stable v2 API; proof scope, freshness and durable effects are unchanged.

- Expose a shared lifecycle result for consumers that must distinguish pending
  cleanup, unknown outcomes, limited completion, and deletion. Validate the
  exact cascade ID and generation and clone limitation details at ownership
  boundaries. The result does not admit work or establish consumer closure.

- Add an immutable provider-owned custom-role replacement value. An explicit
  empty set withdraws that source's grants, without affecting direct and team
  grants. Preserve exact scope, membership and mapping versions, and both
  original sign-in and verified assertion timestamps. The value does not grant
  authority or mutate storage; native owners must verify those separately.

- Add storage-neutral, owner-only credential authority observations with optional
  actual current membership and original bounded freshness. Organization policy
  and credential revocation epochs are separate; member-only reads are unchanged.
  These trusted storage facts grant no authentication or permission.

- Add an explicitly selected password/bearer active-organization API. Selection
  and clear bind one exact session CAS to current organization membership and
  the organization aggregate epoch; current reads deny stale selection without
  returning metadata. Keyed intent excludes observed versions and supports
  original-outcome recovery. Existing unselected-only services are unchanged.
  Durable execution requires the separate native adapter profile.

- Add neutral original-key team custom-role assignment and natural exact-binding
  revocation requests without caller commands or human-target overrides. Exact
  organization, role, team and binding epochs preserve existing raw bounds and
  the shared team epoch. Existing role-operation recovery syntax already accepts
  actual human self-actor bindings; validation does not grant permission or infer
  success from missing bindings. Credential/key/intent export is denied. Raw APIs
  remain unchanged; no durable workflow or HTTP/Reference route is enabled.

- Add neutral original-key direct custom-role assignment and natural exact-binding
  revocation requests without caller commands. Exact organization, role, target,
  membership and binding intent retains raw version semantics; revocation requires
  a positive binding epoch. Original recovery syntax admits actual nonself
  targets without granting authority. Credential/key/intent export is denied;
  tombstones alone prove no successful outcome. Existing raw role APIs remain
  unchanged; these contracts alone enable no durable workflow or HTTP route.

- Add neutral original-key custom-role create/update and natural exact-version
  terminal-delete requests without caller commands. Ordered statement intent
  retains existing intrinsic bounds; catalog membership and current authority
  remain native-owned. Exact self-actor CRUD bindings admit original recovery
  syntax, never success inferred from tombstones. Credential/key/intent export
  is denied. Existing raw role APIs remain unchanged; these contracts alone
  enable no durable workflow or HTTP route.

- Add neutral original-key team rename and natural exact-version terminal-delete
  requests without caller commands. Matching original recovery retains exact
  self-actor scope; tombstones alone establish no successful outcome. Bounded
  validation and custody redaction grant no execution or disclosure authority.
  Existing explicit team APIs are unchanged; no durable workflow or HTTP route
  is enabled by these neutral contracts alone.

- Add keyed team-member admission and naturally repeatable exact-binding removal
  requests, retaining chosen team/user IDs and all four expected epochs without
  a caller command. Exact original team-member bindings admit neutral recovery
  syntax; current authority and durable outcomes remain adapter decisions.
  Credential/key export is denied and existing explicit team APIs are unchanged.
  These contracts alone enable no durable workflow or HTTP route.

- Add an original-key team-creation request preserving the chosen canonical team
  ID, exact organization version and bounded name without a caller command or
  actor override. Matching retries require actual original metadata and current
  manager/session authority, never new execution after an unknown outcome.
  Exact self-actor team-create bindings admit neutral original recovery syntax;
  existing explicit team APIs remain unchanged. These contracts alone enable
  no durable initiating workflow or HTTP route.

- Add a neutral natural-repeat invitation-expiry request binding exact invitation
  and organization versions and a registered non-secret reason, without a key,
  caller command or recipient proof. Repetition requires actual matching original
  metadata and current original-manager/session authority; terminal state alone
  is not a receipt. Existing explicit expiry APIs remain unchanged; this contract
  alone enables no durable initiating workflow or HTTP route.

- Add a neutral original-key owner-transfer request binding the existing member,
  organization and both membership versions and complete original password
  proof. Bounded validation and redacted custody confer no authority. Exact
  transfer bindings can use neutral original-outcome recovery syntax; existing
  preparation and native recovery APIs remain unchanged. This contract alone
  enables no durable initiating workflow or HTTP route.

- Add a neutral natural-repeat self-leave request and exact-self original-outcome
  recovery syntax, without a target, key or caller command ID. Bounded validation
  and redacted custody grant no execution or disclosure authority. Existing
  explicit leave and legacy recovery APIs remain unchanged; these contracts
  alone enable no native workflow or HTTP route.

- Add session-authenticated advisory slug availability in the current tenant,
  without membership or management requirements, organization metadata or a
  reservation promise. Optional `OrganizationSlugReader` preserves existing
  repositories; current policy/session/source checks deny on withdrawal,
  outage or expired original authority. Native readers must include archived
  rows in tenant-local occupancy; create/update uniqueness remains authoritative.

- Add a neutral natural-repeat invitation-rejection request without a client key,
  caller command or invitation proof. Repetition requires actual original
  metadata and current verified intended-recipient authority, not membership or
  manager permission or success inferred from terminal state. Existing explicit
  rejection APIs remain unchanged; this contract alone enables no durable
  initiating workflow or HTTP route.

- Add a neutral natural-repeat invitation-cancellation request without a client
  key, command or recipient proof. Repetition requires actual original metadata
  and current manager authority, never success inferred from a terminal row.
  Existing explicit cancellation APIs remain unchanged; this contract alone
  enables no durable initiating workflow or HTTP route.

- Add original-key invitation-resend request and neutral outcome/delivery-state
  contracts. Preserve the fixed recipient, role and original exclusive expiry;
  retries classify the original successor without reissuing or redelivering it.
  Existing explicit native APIs are unchanged; these contracts alone enable no
  durable execution or HTTP route.

- Add keyed `LifecycleOperationRequest` for exact-version owner archive/restore
  with complete original action-proof intent, and exact original lifecycle
  recovery syntax. Credentials and initiating keys remain non-serializable;
  validation does not authenticate signed proof, current authority or expiry.
  Matching retries must retain original command/proof observations, never
  prepare again. Existing explicit lifecycle APIs are unchanged; these neutral
  contracts alone add no durable execution, HTTP or external cascade profile.

- Add opaque `PreparedInvitationAcceptance` for two-phase native preparation,
  original rate admission and later exact execution. Transports can complete
  pre-handler gates before executing without rebuilding preparation or renewing
  authority. Existing once-only callback and original recovery contracts remain
  unchanged; this interface adds no journal, execution engine or HTTP route.

- Add non-consuming syntax validation and neutral admission/recovery custody for
  once-only invitation acceptance. A transport gate receives authenticated
  original challenge metadata before native execution; explicit recovery retains
  the full original binding and current authentication. No request key, proof
  redisclosure, bare-ID lookup or HTTP route is introduced; existing explicit
  preparation/execution APIs remain unchanged.

- Add keyed `UpdateMemberOperationRequest` for static member-role replacement at
  exact organization/member versions, including owner transitions and original
  outcome recovery syntax. Credentials and initiating keys remain opaque,
  non-serializable custody; native current authority and last-owner checks are
  unchanged. Existing explicit preparation APIs remain compatible; these neutral
  contracts alone do not enable a durable operation or HTTP route.

- Add `InvitationSendOperationRequest` for original-key invitation send without
  caller-allocated command/invitation IDs or submitted addresses. Matching retries
  retain original recipient/version intent and cannot renew authority or proof;
  existing explicit preparation and acceptance contracts remain unchanged.

- Add keyed `UpdateOperationRequest` for bounded name/slug replacement with an
  exact organization version, plus original Update outcome recovery syntax.
  Credentials and the required key remain non-serializable custody; existing
  `UpdateRequest` and preparation APIs are unchanged. These contracts do not
  enable a durable operation or HTTP route by themselves.

- Add transport-neutral operation requests for keyed organization creation and
  member admission, naturally repeatable exact-version member removal, and
  current-authorized original-outcome recovery. Syntax validation is bounded
  and credential custody cannot be serialized; existing preparation APIs remain
  unchanged. Durable operation implementation belongs to the native adapter.

- Add opt-in organization-owned domain evidence with an explicitly trusted
  bounded observer, exact scope/version/time binding and authoritative current
  reads. Original-command recovery preserves historical proof without renewing
  expiry or repeating observation; revocation and archive retirement are terminal.
  Reservations alone still confer no domain ownership or SSO routing authority.

- Add opt-in owner-only native archive/restore with fresh action-bound password
  proof, exact organization versions and current-authorized original recovery.
  Archive denies native child authority and atomically cancels pending invites;
  restore preserves all terminal child states. Hard deletion and external
  integration cascades remain separate unsupported profiles.

- Add opt-in team custom-role assignments and current direct-plus-team permission
  evaluation with shared deny precedence. Exact team binding discovery supports
  fresh clients; deleted teams and stale organization admissions grant nothing.
  Existing direct-only configuration remains unchanged.

- Expose exact member role-binding snapshots through authenticated role reads,
  including absent and revoked versions for fresh-manager revoke/reassignment.
  Stored assignment state remains separate from current membership authority.

- Add opt-in bounded custom roles and direct-member assignments with exact
  registered action/resource permissions, explicit-deny precedence, current
  organization policy fences and terminal deletion. Custom roles cannot grant
  owner/administrator management authority.

- Add opt-in owner/administrator domain reservation, authenticated own-claim
  reads and exact-version withdrawal. Explicit ASCII canonicalization and
  bounded retained claims preserve immutable withdrawn identities; reservations
  are not ownership proof and do not authorize SSO routing.

- Add owner/administrator resend preparation for an exact pending invitation.
  Preserve its recipient, member role and original deadline while selecting the
  next issued version. `Invitation.IssuedVersion` distinguishes later pending
  generations from their terminal transitions; zero retains legacy version1.

- Add owner/administrator static member-role updates with exact organization
  and membership versions, final-owner protection and current role authority.
  Only owners may grant or demote owners; unchanged roles conflict.

- Add owner/administrator invitation expiry with exact versions and registered
  reason codes. Explicit expired version2 is terminal and distinct from natural
  deadline projection at version1; prior invitation APIs remain unchanged.

- Add exact-version invitation rejection for the authenticated intended verified
  recipient without membership or invitation proof, with terminal rejected metadata.

- Add current-recipient invitation listing with bounded stable pages, explicit
  lifecycle visibility, current verified-identifier binding and late-authority
  revalidation, without organization membership or sensitive delivery material.

- Add exact-version pending invitation cancellation for current owners and
  administrators, with terminal cancelled metadata and original-command custody.
  Recipient proof and current recipient credentials are not cancellation authority.

- Add authenticated current-subject organization listing with bounded visible
  pages, stable scoped cursors, per-organization policy filtering and post-policy
  authority/freshness revalidation. The repository list capability is additive.

- Add explicit self-only organization leave with exact organization policy
  version, last-owner protection and current membership disclosure semantics.
  Leaving never revokes unrelated global password/session authority.

- Add an atomic owner-transfer profile for an existing active member, with
  exact organization and both membership versions. The former owner becomes
  an ordinary member; both scoped authority epochs advance without changing
  unrelated global credentials or increasing the owner count.

- Add opt-in exact team reads, versioned bounded name replacement and terminal
  deletion. Retired team IDs cannot be reused; existing membership-only
  configuration and command framing remain unchanged until lifecycle selection.

- Add an opt-in, bounded team-membership profile with owner/administrator
  creation and membership changes, authenticated team/member/mine reads and
  exact versions. Team bindings confer no independent permissions; removed
  organization admissions cannot revive old team membership on re-entry.

- Add bounded owner/administrator organization name and slug update preparation
  with exact organization versions, current action policy and explicit no-op
  conflict semantics; preserve memberships and all other fields.

- Repeat current external organization action policy before prepared execution,
  preserving original session/invitation expiry and denying before protected
  work when policy changes, expires admission or cancels the operation.

- Add selected storage-neutral invitation send/accept preparation for existing
  verified email recipients and member-only grants, plus owner-only safe
  metadata reads. Native capability/delivery composition is required for
  durable execution; resend/cancel and recipient listing remain unselected.
- Preserve invitation aggregate versions and the original invitation ID in
  committed/unknown outcomes without changing existing membership receipts.
- Add experimental explicit-organization create/read and membership
  admission/list/removal policy with real session admission, scoped permission
  checks, optimistic versions, bounded limits and last-owner protection.
- Define immutable adapter transaction/recovery handoff and explicit durable
  outcomes; commands and authentication reject automatic serialization.

This is an initial experimental profile, not a stable API or full organization
unit release. Use the optional native PostgreSQL module for durable operations.
