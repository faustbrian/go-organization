# Existing-linked OAuth2 provider-role replacement

`postgres.Repository.ApplyOAuth2ProviderRoleGrantUpdate` is the distinct
enterprise OAuth2 adapter for the existing provider-owned role replacement.
It accepts the existing `ProviderRoleGrantUpdate` and original registered
callback `Work`, owner and command. It adds no replacement engine, transaction,
session issuance, account linking, JIT membership or role admission policy.
OIDC and SAML keep their existing adapters and contracts unchanged.

The federation owner must prepare the existing `ProviderRoleGrantSet` from an
explicit authoritative `ProviderRoleGrantInput`. In particular, `AssertedAt`
must be the valid, verified issuance checkpoint supplied by that owner. The
adapter does not ingest OAuth2 claims or substitute account observation time,
the callback clock, token exchange time or `Work`'s identity clock sample.
A provider profile with no verified issuance checkpoint does not gain a
repeat-sync profile through this adapter. Original flow time and asserted time
remain part of the existing exact replacement identity and ordering checks.

The existing constructor rejects a nil role set; a non-nil empty set remains
an explicit authoritative withdrawal. Current membership, provider generation,
mapping version, bounded custom roles, replacement ordering and aggregate
version prediction remain enforced by the existing replacement owner.
Application-owned direct/team assignments are not changed.

The new account path decodes only `kernel.SSOOAuth2SigninAccount`, verifies its
tenant and selected user against the prepared replacement, then requires
`Work.RequireSSOOAuth2SigninProviderAccount`. Metadata is not authentication.
The admitted SSO callback owner still owns the installed organization/provider
namespace, verified external evidence, selected mapping, provider/profile and
current policy checks. This mirrors the existing OIDC owner split; the adapter
neither derives a competing namespace nor permits a caller-selected account.

Call once after the callback's native session locks and before its first
organization fence, in the same original `Work`. Include `update.Field()` in
the exact callback command before reservation, propagate every error, retain
the owner's final current-provider/account checks, and recover through the
original coordinator. No standalone application call is authorized by this API.

## Native consumer proof prerequisite

Organization's focused tests cover typed OAuth2 metadata selection and denial
without real registered `Work`; they do not prove a callback commit. The native
happy-path proof requires downstream SSO selection of its real
`sso.oauth2-login-callback` owner, original pre-authentication preparation and
one-use capability, existing linked account, verified `AssertedAt`, exact update
field, current member/provider observations and the original coordinator's
Apply/final checks. A metadata-only command, fabricated `Work` or alternate
mutation participant cannot substitute for that fixture. This adapter does not
claim that downstream repeat sync or a whole enterprise journey is complete.
