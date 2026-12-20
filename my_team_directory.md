# Scoped own-team directory

`Service.ListMyTeamDirectory` selects the cataloged
`identity.organization.team.list-mine` page contract. It returns at most 200
current own teams and an opaque continuation of at most 512 bytes. Existing
`ListMyTeams` and trusted raw `Repository.Read` keep their 100-row ceilings and
literal TeamID continuations, including valid imported IDs resembling frames.

```go
page, err := organizations.ListMyTeamDirectory(ctx, organization.MyTeamDirectoryRequest{
    Authentication: auth,
    OrganizationID: organizationID,
    Limit: 200,
    CorrelationID: correlationID,
})
// After handling err, pass page.NextCursor unchanged on the next request.
```

The original current native organization membership, authorization epoch,
authenticated session and external `identity.organization.team.list-mine` policy
remain authoritative. Only the actual actor's live team bindings under their
current organization-membership epoch provide visibility. Static owner or
administrator status is not a MyTeams visibility bypass. No caller target,
alternate operation, session or visibility flag is accepted.

Every page rechecks session and primary metadata after policy. The non-authorizing
locator binds tenant, actual actor, organization, deployed policy identity/version,
current organization generation, membership/authorization epochs, static role,
and team-profile/lifecycle versions. Changed authority invalidates a continuation;
restart with an empty cursor under current authority. The ASCII-space framing is
disjoint from all legal raw IDs. No result or locator is a grant, snapshot lease,
authorization decision or retained cursor state. Errors return no partial page.

`MyTeamDirectoryReader` is an optional capability on the existing repository. Its
PostgreSQL adapter fixes `ListMyTeams`, so the original query's manager-bypass
binding remains false and current own-binding eligibility precedes the keyset
limit. Original ordering, authority, freshness and rows lifecycle are retained.
No SQL predicate, index, migration, permission engine or clock authority is added;
there is no fallback to global directory or raw-cursor semantics.

The bounded PostgreSQL query check reaches the selected 10,000-team catalog/config
ceiling with 202 own and 9,798 other-user teams, analyzed fixture statistics, typed
false bypass binding, sparse/dense/deep/no-match pages and a separate tenant.
Read-only plan measurements roll back; actual primary reads perform no writes.
This is not a cold-cache, concurrent-load, production-scale or whole-unit claim.
Reference adds only an explicit direct consumer; no HTTP route or default changes.
