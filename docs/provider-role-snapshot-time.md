# Selected OAuth2 provider-role snapshot time

`ProviderRoleGrantInput.AssertedAt` retains its existing meaning: the issuer's
verified assertion issue time used by OIDC and SAML. Its UTC microsecond
precision, replacement ordering and JSON encoding are unchanged.

An optional selected extension describes a different source of time evidence:
an authenticated, provider-attested identity endpoint contract that supplies a
complete role-bearing snapshot and its positive canonical Unix-seconds time.
No existing provider or generic OAuth2 implementation is claimed to supply this
guarantee. It is not a named-provider driver or a reinterpretation of issuer
time, account observation time, callback time or arbitrary `updated_at` data.

Construct `OAuth2ProviderRoleSnapshot` with `NewOAuth2ProviderRoleSnapshot` and
an `OAuth2ProviderRoleSnapshotSpec` containing the selected `EndpointContractID`,
nonzero `PolicyVersion` and original `SnapshotAt`. Time is normalized to UTC;
fractional seconds, including microseconds, are rejected rather than coerced.
The immutable value is comparable. `Value` returns its exact contract, policy
and timestamp; the zero value is invalid.

Put that value in `ProviderRoleGrantInput.TimeEvidence`, leave `AssertedAt`
zero and call `NewOAuth2ProviderRoleGrantSet`. This explicitly selected
`OAuth2ProviderRoleGrantSet` is neither assignable nor convertible to the legacy
`ProviderRoleGrantSet` accepted by issuer-only native writers. Even its `Value`
projection is rejected by the legacy `NewProviderRoleGrantSet` constructor.
The legacy constructor remains issuer-only: leave `TimeEvidence` nil and supply
the existing issuer `AssertedAt`. Each constructor requires its own one variant;
mixed, missing, zero, pointer or unknown embedded evidence is rejected.
Nil `TimeEvidence` is omitted from JSON, preserving the old issuer input's bytes;
snapshot JSON carries a distinct kind and exact contract, policy and time.

Each type's `CheckReplacement` preserves strictly newer flow start, current scope
and nonregressing member/mapping versions. It also rejects evidence-kind or
endpoint-contract changes, policy regression and older snapshot timestamps.
Equal snapshot times are permitted only with a strictly newer original flow,
matching the existing equal-issuer-second rule. This is ordering, not freshness
or permission: the federation owner still validates all endpoint guarantees,
current provider policy, original proof freshness and role mapping.

This root value does not select an OAuth2 adapter, authenticate an endpoint,
create membership, grant a role or persist anything. Native snapshot storage,
typed intent binding, transaction fences and downstream OAuth2 selection must
be implemented separately before this evidence can be used by a durable owner.
The [existing native OAuth2 adapter](oauth2-provider-role-grants.md) remains an
issuer-checkpoint profile until its owner explicitly adds snapshot persistence.
