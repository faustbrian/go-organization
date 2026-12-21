# Current member role display

`Service.GetActiveRole(ctx, ActiveOrganizationReadRequest)` implements the
non-authorizing Go display boundary for
`identity.organization.member.active-role-get`. The existing opt-in
active-organization password/bearer profile owns authentication and exact
session selection. The request has no organization, user or session override.
It requires its own `member.active-role-get` action, not `active-get`,
`member.active-get`, `role.list` or a management role.

The selected result is `ActiveRoleSummary`:

* `StaticRole` is the current member's existing `StaticRoleDescriptor`: the
  actual static `Role`, tenant, organization and deployed policy ID/version.
  The external static policy is opaque; this descriptor does not enumerate
  its grants or invent a persisted static-role ID/version.
* `DynamicRoles` contains the existing effective `DynamicRole` snapshots for
  that member, in bytewise ID order. Each retains its actual ID, name, record
  version and exact `RoleStatement` values, including permission ID, resource
  ID and Allow or Deny. These owned slices can be changed by the caller without
  changing stored roles. Duplicate role identities are rejected.
* `SessionID`/`SessionVersion`, `OrganizationVersion`, `MemberVersion`,
  `MemberAuthorizationVersion`, `DynamicPolicyVersion` and
  `TeamBindingsVersion` identify the observed session, aggregate, member and
  selected immutable configuration epochs. They are provenance, not leases.

The former draft `EffectiveRole.Permissions []authorization.PermissionID`
wording is replaced for this selected display profile. That upstream scalar
type does not exist, and a scalar permission ID cannot preserve resource scope
or explicit deny semantics. There is deliberately no unconditional effective
grant list. `CheckPermission` remains the authoritative exact-resource check;
consumers must never authorize from this summary.

The existing own-member `CheckPermission` repository projection resolves
current direct roles and the already-selected team/provider role owners.
This operation does not enable another role profile. Its snapshots distinguish
static policy provenance from actual dynamic role records, but do not claim
which direct/team/provider binding supplied a role: that union projection does
not return binding-source provenance. No additional member's or manager's role
directory is read. A static-only composition does not query dynamic storage.

The catalog's bounds remain 32 total role identities, including the one static
role, and 128 total dynamic statements, counting Allow and Deny separately.
Existing per-role statement and encoded-size limits also apply. Overflow,
duplicate identities, unknown statements, incomplete role pages, changed
membership/organization epochs or changed exact session selection fail with
`ErrForbidden` and a zero summary; storage failures retain their established
safe error. Results are never silently truncated.

The complete role projection is fenced by the original organization/member
epochs and a final exact session revalidation. A session with no selection
returns `Selected == false`, its session ID/version and zero role/epoch fields,
after its own action admission; this is distinct from denial or unavailability.

This API neither changes existing authentication/authorization operations nor
adds an HTTP route. Root policy tests do not establish native PostgreSQL or
Reference composition, publication or whole-platform qualification.
