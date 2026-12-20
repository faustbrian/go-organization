# Scoped team roster

`Service.ListTeamRoster` selects the catalog's scoped `team.member-list` page.
It is additive: `ListTeamMembers` and `TeamReadRequest` retain their original raw
UserID cursors and 1..100 limit, including canonical imported IDs.

```go
request := organization.TeamRosterRequest{
    Authentication: authentication,
    OrganizationID: organizationID,
    TeamID: teamID,
    Limit: 200,
    CorrelationID: "team-roster",
}
page, err := organizations.ListTeamRoster(ctx, request)
// For another page, preserve the original scope and return the cursor unchanged.
request.Cursor = page.NextCursor
```

The selected limit is 1..200. `TeamRosterPage.Members` owns current bindings in
exclusive bytewise UserID order. Empty `NextCursor` is the observed end. A cursor
is empty or at most 512 opaque bytes, never a raw UserID. The disjoint header
contains ASCII space, which legal raw IDs exclude. Neither API reserves IDs for
the other representation.

Continuations bind the tenant, actual authenticated actor, organization, team,
deployed policy and team profile, current organization/team generations and the
actor's membership/authorization versions and static role. Changed scope or
authority denies the old continuation without a partial page. This is not a
retained snapshot or permission lease; every call still needs current native
session, membership and team authority plus the original external
`identity.organization.team.member-list` policy. A current member can read their
own team; original owner/administrator authority can read other teams. No target
user or alternate session selector is accepted.

The existing read admission rechecks native session and organization/member
state after policy. The selected profile additionally fences the exact team
snapshot across that callback. It never renews session activity or original
freshness, mutates membership, assigns roles, or constructs authentication from
returned metadata. Errors and unavailable authority yield a zero page.

Storage adapters opt in through `TeamRosterReader`; existing `Repository`
implementations remain source-compatible and continue serving raw reads. The
trusted query is not authentication. It must enforce the same primary current
own-team/manager and exact admission-version checks as the original owner, and
return independently owned complete authority snapshots with bounded rows.
Missing selected support fails closed rather than falling back to raw paging.

The PostgreSQL adapter shares the original authority/read implementation and
unchanged eligibility/keyset SQL. Only its selected entry point permits 200;
public raw `Repository.Read` still permits at most 100. No migration, store,
cursor key, permission engine, cache or worker is introduced. Historical stale
bindings can still increase examined work despite the output limit; the existing
read deadlines remain the ceiling. No production-scale improvement is claimed.

Native `Service` and `OperationService` expose this same selected read. Reference
adds an explicit direct consumer with graph tenant/lifetime and existing team
selection guards; it does not enable a new HTTP route or cookie-reader profile.
