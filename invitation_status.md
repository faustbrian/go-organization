# Invitation status selection

`InvitationService.List` accepts an optional `InvitationReadRequest.Statuses`
selection. Supply at most five distinct values: `InvitationPending`,
`InvitationAccepted`, `InvitationExpired`, `InvitationCancelled` and
`InvitationRejected`. Unknown values and duplicates are invalid. The service
copies and sorts the selection; caller order does not change its meaning.
Status selection is not accepted by the single-invitation `Get` method.

```go
request := organization.InvitationReadRequest{
    Authentication: authentication,
    OrganizationID: organizationID,
    Statuses: []organization.InvitationStatus{
        organization.InvitationPending,
        organization.InvitationExpired,
    },
    Limit: 25,
    CorrelationID: "invitation-status-list",
}
page, err := invitations.List(ctx, request)
// For another page, preserve authentication, organization and the status set.
request.Cursor = page.NextCursor
```

Selected pages accept the catalog's limit of 1..200; empty selections retain
the legacy 1..100 limit. Filtering happens in the primary query
before its keyset limit, not by dropping entries from an unfiltered page.
Pending invitations at their exclusive expiry classify as expired, alongside
explicitly expired records. All records in a filtered page use the same trusted
clock cutoff selected for that primary read. A later page reads current state
again; this is not a retained snapshot. Earlier insertions or status changes
may require restarting a listing.

Filtered continuations are opaque `invitation-status-v1: ` locators using the
existing bounded organization-cursor framing. Return them unchanged, with the
same tenant, authenticated owner, organization, policy and selected status set.
Reordering that set is harmless; changing or removing it rejects the returned
continuation. A cursor is only a keyset position, never authority: every page
still authenticates the actual session and requires current owner disclosure.

An empty or nil filter preserves the legacy unfiltered page and raw invitation-ID
continuation without interpreting any raw ID as a locator. The new header's ASCII
space cannot occur in a legal raw ID, so a newly returned filtered locator cannot
be used as an unfiltered continuation. Previously returned dot-header locators
remain accepted only with an explicit nonempty status set and their original
scope check. No cursor signing key, replay table or new authentication authority
is introduced.

Natural expiry projection does not mutate a row, advance its version, revoke a
proof, renew an expiry or prove delivery. Invitation metadata remains separate
from capability consumption, membership and delivery-owner authority. No bearer
proof or delivery ciphertext is added to list results.

The PostgreSQL adapter consumes the exact status selection and trusted
`InvitationQuery.StatusAt` cutoff. Custom repositories implementing the existing
interface must apply those predicates before pagination when the filter is
selected; a returned record outside the selected effective states fails closed.
Legacy queries keep both fields absent. The installed invitation-order indexes
are reused: the output limit does not bound scanned historical rows for sparse
filters. The existing native read deadline remains the ceiling; no timeout is
widened and no schema migration is required.
