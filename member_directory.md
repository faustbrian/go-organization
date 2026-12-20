# Scoped unfiltered member directory

`Service.ListMemberDirectory` selects the empty-search
`identity.organization.member.list` page contract: at most 200 current active
members and an opaque continuation of at most 512 bytes. It reads only the
existing safe UserID/static-role/version membership projection, not identity
names, email addresses, identifiers or a derived permission union.

```go
page, err := organizations.ListMemberDirectory(ctx, organization.MemberDirectoryRequest{
    Authentication: auth,
    OrganizationID: organizationID,
    Limit: 200,
    CorrelationID: correlationID,
})
// After handling err, pass page.NextCursor unchanged on the next request.
```

The original core service authentication profile, current organization membership
and canonical `identity.organization.member.list` external policy remain the
authority. This is not an owner-only API. No caller target user, Search, PII or
alternate operation selector is accepted. Existing `ListMembers` callers retain
literal raw UserID cursors and the 100-row empty-search ceiling; nonempty literal
search keeps its existing scoped 200-row profile and unchanged cookie variants.

The new locator binds tenant, actual actor, organization, deployed policy
identity/version, current organization generation, membership/authorization
epochs and static role. Its ASCII-space framing is disjoint from all legal raw
IDs and separate from search continuations. Changed authority invalidates a
continuation: restart with an empty cursor under current authority. No locator or
row is a grant, retained snapshot, permission decision or session renewal.

The service authenticates and reads current metadata again after policy, retaining
the original observation deadline and rejecting changed generations before
disclosing any result. `MemberDirectoryReader` is an optional capability on the
existing repository; missing support does not fall back to raw semantics.

The PostgreSQL reader uses the original primary metadata owner and unchanged
`memberListStatement`/row scanner, with a final same-owner generation fence around
row loading. Private row validation and SQL scanning are shared with old callers
without changing their bounds, query text, error or deadline contracts. There is
no new membership store, authorization engine, index, migration or clock owner.

The bounded query check measures the unchanged typed query with 1,000 active and
2,000 retained removed records in one hot scope, a separate tenant, analyzed
statistics and warm local cache. Read-only plan measurements roll back. This is
not writer-quota admission, production-scale, concurrent-load or whole-unit proof.
Reference adds only an explicit direct consumer; no HTTP route or default changes.
