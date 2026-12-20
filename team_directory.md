# Scoped team directory

`Service.ListTeamDirectory` selects the cataloged `identity.organization.team.list`
page contract without changing `ListTeams` or the trusted raw `Repository.Read`
API. It returns at most 200 current teams and an opaque continuation of at most
512 bytes. Existing raw readers retain their original 100-row ceiling and literal
TeamID cursors, including valid imported IDs that resemble earlier cursor frames.

```go
page, err := organizations.ListTeamDirectory(ctx, organization.TeamDirectoryRequest{
    Authentication: auth,
    OrganizationID: organizationID,
    Limit: 200,
    CorrelationID: correlationID,
})
// After handling err, pass page.NextCursor unchanged on the next request.
```

The original current native organization membership and authorization epoch,
static owner/administrator requirement, authenticated session, and external
`identity.organization.team.list` policy remain authoritative. There is no
arbitrary target actor, session, alternate operation or team-visibility flag.
The service rechecks session and primary metadata after policy before disclosing
any page; denied, unavailable or changed-authority reads return no partial result.

The non-authorizing locator binds tenant, actual actor, organization, deployed
policy identity/version, current organization generation, actor membership and
authorization epochs, static role, and team-profile/lifecycle versions. Changes
invalidate a previously returned continuation; restart with an empty cursor
under current authority. The ASCII-space framing is disjoint from all legal raw
IDs. It is not a retained snapshot, permission decision, grant or lease.

`TeamDirectoryReader` is an optional capability on the existing repository. The
PostgreSQL adapter fixes the original `ListTeams` operation and reuses the same
primary query, manager/current-membership checks, ordering and rows lifecycle.
No SQL predicate, index, migration, permission engine, durable cursor store or
clock authority is added. A repository without the selected capability remains
unavailable through this API rather than falling back to raw semantics.

The retained bounded PostgreSQL check measures the unchanged typed query at a
selected fixture's actual 1,000-team configuration ceiling, including 100/200-row
pages, deep pagination, no match and a separate tenant. This does not claim cold
cache, concurrent-load, production-scale or whole-unit qualification. Reference
composition adds only an explicit direct consumer; no HTTP route or default
selection changes.
