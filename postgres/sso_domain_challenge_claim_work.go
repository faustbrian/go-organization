package postgres

import (
	"context"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

const lockSSODomainChallengeOwnerSQL = `SELECT version::text FROM organization.organizations
WHERE tenant_id=$1 AND organization_id=$2 AND state='active' FOR SHARE`

// The global requested-domain partial unique index bounds this to one claim.
// Lock the organization first in a separate statement: after a wait the claim
// read must see the current snapshot, not an earlier joined statement snapshot.
const lockSSODomainChallengeClaimSQL = `SELECT tenant_id,organization_id,claim_id,canonical_domain,state,version::text,proof_retired
FROM organization.domain_claims WHERE canonical_domain=$1 AND state='requested'
AND tenant_id=$2 AND organization_id=$3 AND claim_id=$4 FOR SHARE`

// RequireSSODomainChallengeClaim fences the native requested claim selected by
// authenticated preparation. It borrows only the exact domain-challenge owner's
// original command during ApplyFeature or CheckFeatureCommit; it does not
// authenticate, authorize, resolve an untrusted claim, or return ownership proof.
// The caller must retain its original protected session and management fences
// and propagate errors before revealing the challenge. OwnershipVersion is the
// organization version, not claim version or challenge generation: reservation
// and withdrawal advance that version, preventing replacement-claim ABA.
// The same claim ID, domain, claim version and non-retired active organization
// remain SHARE locked until the coordinator finishes. Work cannot escape.
// Install DomainClaimMigrationSource and DomainEvidenceMigrationSource first.
func (r *Repository) RequireSSODomainChallengeClaim(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, intent kernel.SSODomainChallengeIntent, expected organization.DomainClaim) error {
	if r == nil || r.pool == nil || ctx == nil || owner == nil || !validSSODomainChallengeClaim(expected) {
		return organization.ErrInvalidInput
	}
	if err := w.RequireSSODomainChallenge(ctx, owner, command, intent); err != nil {
		return err
	}
	binding, _, _, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	if expected.TenantID != binding.TenantID || string(expected.OrganizationID) != intent.OrganizationID ||
		string(expected.ID) != intent.ClaimID || expected.Domain != intent.Domain || expected.Version != intent.ClaimVersion {
		return identity.ForbiddenError{}
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()

	var ownerVersion string
	rows, err := w.Query(bounded, lockSSODomainChallengeOwnerSQL, string(expected.TenantID), string(expected.OrganizationID))
	if err := one(rows, err, &ownerVersion); err != nil {
		return err
	}
	if err := requireSSODomainChallengeOwnershipVersion(ownerVersion, intent.OwnershipVersion); err != nil {
		return err
	}
	var tenant, org, claimID, domain, state, version string
	var retired bool
	rows, err = w.Query(bounded, lockSSODomainChallengeClaimSQL, expected.Domain, string(expected.TenantID), string(expected.OrganizationID), string(expected.ID))
	if err := one(rows, err, &tenant, &org, &claimID, &domain, &state, &version, &retired); err != nil {
		return err
	}
	claimVersion, err := positive(version)
	if err != nil {
		return err
	}
	current := organization.DomainClaim{TenantID: identity.TenantID(tenant), OrganizationID: organization.ID(org), ID: organization.ID(claimID), Domain: domain, State: organization.DomainClaimState(state), Version: claimVersion}
	if _, err := ssoDomainChallengeClaim(current, retired, expected); err != nil {
		return err
	}
	return bounded.Err()
}

func validSSODomainChallengeClaim(c organization.DomainClaim) bool {
	domain, err := organization.CanonicalDomain(c.Domain)
	return err == nil && domain == c.Domain && scope(string(c.TenantID)) && scope(string(c.OrganizationID)) &&
		scope(string(c.ID)) && c.State == organization.DomainRequested && c.Version == 1
}

func ssoDomainChallengeClaim(current organization.DomainClaim, retired bool, expected organization.DomainClaim) (organization.DomainClaim, error) {
	if retired || !validSSODomainChallengeClaim(current) || !validSSODomainChallengeClaim(expected) || current != expected {
		return organization.DomainClaim{}, identity.ForbiddenError{}
	}
	return current, nil
}

func requireSSODomainChallengeOwnershipVersion(current string, expected uint64) error {
	if expected == 0 || current != strconv.FormatUint(expected, 10) {
		return identity.ForbiddenError{}
	}
	return nil
}
