# Current-recipient invitation detail

The invitation-get catalog includes both the intended verified recipient and
organization invitation management. These are distinct profiles. The existing
manager `InvitationService.Get` remains owner-only and returns its existing
`InvitationDelivery` projection.

The native bearer `InvitationService.GetMine` takes an
`InvitationGetMineRequest` with the original authenticated recipient, one
tenant-unique invitation ID and a correlation ID. It returns one `Invitation`,
the same scalar metadata that `ListMine` would return for that record at the
same observation time. No organization or recipient selector, delivery state,
email address or invitation proof is accepted or returned.

GetMine is an exact selection from the existing recipient list admission and
does not create another permission action. The service uses
`identity.organization.invitation.list-mine` on the authenticated `identity.user`
and the same native current verified identifier ID/version set, policy revision,
session and second primary observation checks. Natural expiry changes only the
returned classification. A record absent from the recipient's current verified
scope returns a zero value and `ErrForbidden`.

An adapter opts in through `InvitationGetMineReader`, which must supply the
same current directory snapshot and at most one exact matching row. The
[PostgreSQL adapter](postgres/README.md#current-recipient-detail) uses the
existing primary and installed tenant/invitation key. No new mutation,
capability verification, HTTP route, configuration permission or authenticating
credential profile is enabled.
