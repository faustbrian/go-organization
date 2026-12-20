# Member UserID search

`Service.ListMembers` accepts optional `ReadRequest.Search`. The selected field
is only the member's already-visible `UserID`: matching is a literal,
case-sensitive substring of its exact UTF-8 bytes. No name, email, identifier,
credential or hidden attribute is read or searched. Adding those fields needs
a separately authorized identity/privacy projection, not a join inferred from
membership access.

```go
page, err := organizations.ListMembers(ctx, organization.ReadRequest{
    Authentication: authentication,
    OrganizationID: organizationID,
    Search: "member-",
    Limit: 25,
    CorrelationID: "member-search",
})
```

Search is empty or at most 128 valid UTF-8 bytes. NUL is rejected because native
PostgreSQL text cannot represent it. Nothing is trimmed, case-folded or Unicode
normalized. `%`, `_` and backslash are ordinary characters, not patterns. A
query containing whitespace is preserved and cannot match whitespace-free IDs.
Do not log the supplied query; it may contain private text despite the narrowly
selected searchable field. `Get` and native non-list operations reject nonempty
search rather than ignoring it.

Nonempty search allows the catalog's page limit of 1..200. Filtering happens
before the primary keyset limit; results are in exclusive bytewise UserID order.
Continue using the returned opaque `member-search-v1: ` locator unchanged with
the same tenant, authenticated user, organization, policy and exact search.
Changed or removed search rejects that continuation. A locator is not a grant
or retained snapshot: every page still needs the actual session, current active
membership and existing external `identity.organization.member.list` policy.
This profile does not invent an owner-only restriction. Changed membership,
organization state, policy errors or expired original admission return no page.

Empty search retains the original 1..100 limit and raw UserID continuation.
The selected locator has an ASCII-space separator, which every legal raw UserID
excludes. Empty search never interprets raw IDs as locators, even when an imported
ID resembles a versioned frame. Legacy readers/queries are unchanged when this
profile is not selected. Custom `Repository` implementations must
apply nonempty `Query.Search` before pagination; unrelated returned members fail
closed. No new store, cursor signing key, schema migration or cache is required.

The native adapter uses literal `strpos` against the existing member projection
and reuses its installed order indexes. Returned limits do not bound scanned
members for sparse matches; the existing native read deadline remains the work
ceiling. This is not a production-scale or index-benefit claim.

The existing native operation facade and opt-in Reference direct consumer pass
the complete request unchanged. Search is not added to HTTP query decoders or
the separate cookie-reader request profiles by this slice.
