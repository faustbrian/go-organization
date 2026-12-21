# Native OAuth2 JIT membership participant

`postgres.Repository.ApplyOAuth2ProviderJITMembership` selects the OAuth2
creation-receipt profile of the existing JIT membership owner. It accepts the
existing `ProviderJITMembership`, prepared with `NewProviderJITMembership` from
the original owner-only observation, exact target and trusted composition's
capacity settings. The input, constructor, field digest and expected successor
remain unchanged; they are intent, not membership or authentication authority.

The new entry point reads only `Work.SSOOAuth2JITUser`. Identity must already
have created that user through its native OAuth2 JIT owner in the same original
registered callback Work. Its protocol, participant, original command and
evidence deadline remain checked by the kernel receipt owner. The participant
does not accept an OIDC receipt, identity lookup, existing linked account,
caller-supplied user object or reconstructed Work as creation authority.

The shared membership path requires the exact initial active user (version 1)
in the prepared tenant and target. It retains the existing tenant serialization,
current active organization/credential epochs, member/per-user capacity checks,
never-before-existing membership check, scoped authority initialization and
single organization-policy epoch advance. It always persists ordinary
`RoleMember`; no role selector, membership engine or journal is added.
The original OIDC entry point still selects `Work.SSOOIDCJITUser` through this
same unchanged policy and write path.

Include `prepared.Field()` in the original callback command before reservation.
Invoke once after Identity's native creation and before session organization
fences. The callback must propagate errors, retain its provider, opt-in and
original flow/final-commit checks, and recover only through the original
coordinator. Any failure must roll back identity, membership and other
provisional effects together. No transaction or session is opened here.

## Native consumer proof prerequisite

Focused Organization tests prove typed input/capacity binding, exact initial
target validation and denial without original Work. They do not fabricate an
Identity creation receipt or claim a native callback commit. A positive native
consumer fixture requires downstream SSO selection of its real registered
OAuth2 callback owner, original one-use/pre-authentication preparation and
explicitly admitted OAuth2 JIT policy/evidence. That owner must call Identity's
`SSOOAuth2JITDomain.Apply`, then this membership participant in the same Work,
and commit through its existing coordinator. A synthetic metadata command or
another participant cannot substitute for that composition.

This prerequisite alone does not enable first-login provisioning in SSO or
Reference, change existing-linked role sync, add SAML JIT, or establish that a
whole enterprise first-login journey is complete.
