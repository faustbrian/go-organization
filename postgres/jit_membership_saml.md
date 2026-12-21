# SP SAML JIT membership receipt adapter

`ApplySAMLProviderJITMembership` delegates to the existing ordinary-member writer
with the exact original-Work `kernel.Work.SSOSAMLJITUser` creation receipt. It
adds no membership policy, transaction, journal, role grant or session issuer.
The provider owner must prepare the existing bound owner/target/capacity intent,
create the new identity first, and propagate every failure to the original Work.
Other protocols, reconstructed commands and borrowed Work do not supply a SAML
creation receipt. Legacy membership methods remain unchanged.

The adapter consumes public Kernel `4846cdb02c78` through normal module
resolution, retaining the selected TEAM/root and provider-snapshot floors.
It adds no schema or SQL and does not change the generic membership owner.
Guard tests reject missing original Work and zero preparation. The dedicated
`TestSAMLProviderJITMembershipSharesOriginalWork` integration fixture borrows
the existing organization fixture and registers a controlled SAML preparation
participant. The real public Kernel creator, one-use capability, organization
membership owner, audit and outbox participants execute under the actual
coordinator. It checks an ordinary member/authority plus organization successor,
original replay once, returned-Work refusal, and a later commit-fence failure
after observing the actual identity/member/authority writes inside Work. That
failure must leave no identity, membership or authority rows and must preserve
the predecessor organization counts/version.

This does not verify a SAML assertion or issue a usable session. The selected
native SAML callback must still demonstrate provider admission, factors and
session together, with original recovery, before Reference first-login proof.
