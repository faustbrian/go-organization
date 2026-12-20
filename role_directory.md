# Scoped role directory

`Service.ListRoleDirectory` is an additive `identity.organization.role.list`
read. The optional native reader and Reference delegate keep the original
current session, active organization/membership, manager and external policy
owners. A custom role binding does not confer role-management authority.

The immutable `RoleDirectoryEntry` has two distinct provenances:

* `Static()` describes the existing `Role` enum (`administrator`, `member`,
  `owner`) in the actual tenant/organization and deployed policy ID/version.
  It does not invent a persisted role ID, role-record version or permission set.
* `Dynamic()` copies the actual persisted `DynamicRole`, including its ID,
  record version, name (up to 256 UTF-8 bytes), and exact permission/resource/
  Allow-or-Deny statements. There are no fabricated authorization statement IDs.
  Statement slices are copied at the owner and accessor boundaries.

Static roles sort lexically first, followed by dynamic roles in bytewise ID
order. Limits 1..200 are accepted; the unchanged native retained-role maximum is
100 identities, so at most 103 active entries exist. Deleted dynamic identities
continue to count against the existing quota but are not listed. Static-only
composition needs no dynamic-role migration or history.

Return the opaque `RoleDirectoryCursor` unchanged. Its kind-tagged locator is
bounded to 512 bytes and bound to the tenant, actual actor, organization,
deployed policy/configuration and current organization/membership/authorization
versions. It is not a permission grant or snapshot lease. Scope or authority
changes require a fresh listing; failures return no partial metadata.

The original `Role`, `DynamicRole`, role CRUD, `ListDynamicRoles` raw-ID cursor
and 100-row maximum are unchanged, including legal imported IDs resembling a
directory token. No role, policy, assignment, or permission engine is added.
`CheckPermission` remains authoritative for each resource, including direct/
team assignment, deny precedence and current membership. This directory is not
an active/effective-role projection. That separate catalog contract still needs
resource/effect/assignment provenance reconciliation.

The Reference `OrganizationService.ListRoleDirectory` adds a direct Go consumer
only. It does not add or change an HTTP route. Public module publication must
pin the root prerequisite before native, then pin both in Reference.
