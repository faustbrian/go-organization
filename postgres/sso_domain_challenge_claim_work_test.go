package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func TestSSODomainChallengeRequestedClaimRetainsNativeOwnership(t *testing.T) {
	requested := organization.DomainClaim{TenantID: "tenant", OrganizationID: "organization", ID: "claim", Domain: "example.com", State: organization.DomainRequested, Version: 1}
	for _, tc := range []struct {
		name string
		edit func(*organization.DomainClaim, *bool)
	}{
		{"requested current", func(*organization.DomainClaim, *bool) {}},
		{"other tenant", func(c *organization.DomainClaim, _ *bool) { c.TenantID = "other" }},
		{"other organization", func(c *organization.DomainClaim, _ *bool) { c.OrganizationID = "other" }},
		{"other domain", func(c *organization.DomainClaim, _ *bool) { c.Domain = "other.example" }},
		{"other claim", func(c *organization.DomainClaim, _ *bool) { c.ID = "other" }},
		{"wrong ownership version", func(c *organization.DomainClaim, _ *bool) { c.Version = 2 }},
		{"missing claim", func(c *organization.DomainClaim, _ *bool) { c.ID = "" }},
		{"noncanonical domain", func(c *organization.DomainClaim, _ *bool) { c.Domain = "EXAMPLE.COM" }},
		{"withdrawn", func(c *organization.DomainClaim, _ *bool) { c.State = organization.DomainWithdrawn }},
		{"retired", func(_ *organization.DomainClaim, retired *bool) { *retired = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current, retired := requested, false
			tc.edit(&current, &retired)
			got, err := ssoDomainChallengeClaim(current, retired, requested)
			if tc.name == "requested current" {
				if err != nil || got != requested {
					t.Fatalf("current requested claim = %#v, %v", got, err)
				}
				return
			}
			if _, forbidden := errors.AsType[identity.ForbiddenError](err); !forbidden || got != (organization.DomainClaim{}) {
				t.Fatalf("non-current ownership returned claim = %#v, %v", got, err)
			}
		})
	}
}

func TestSSODomainChallengeFenceRejectsMissingRepository(t *testing.T) {
	claim := organization.DomainClaim{TenantID: "tenant", OrganizationID: "organization", ID: "claim", Domain: "example.com", State: organization.DomainRequested, Version: 1}
	for _, repository := range []*Repository{nil, {}} {
		err := repository.RequireSSODomainChallengeClaim(t.Context(), kernel.Work{}, nil, identity.Command{}, kernel.SSODomainChallengeIntent{}, claim)
		if !errors.Is(err, organization.ErrInvalidInput) {
			t.Fatalf("uninitialized repository and no original Work admitted: %v", err)
		}
	}
}

func TestSSODomainChallengeOwnershipVersionRejectsReplacementABA(t *testing.T) {
	// Requested claims always start at version 1. The owner aggregate advances
	// on withdrawal and a new reservation, so an old public request must fail
	// even though a replacement's claim version is also 1.
	for _, tc := range []struct {
		name     string
		current  string
		expected uint64
		allowed  bool
	}{
		{"same owner snapshot", "7", 7, true},
		{"withdrawn and replaced", "9", 7, false},
		{"future snapshot", "7", 9, false},
		{"zero snapshot", "0", 0, false},
		{"noncanonical snapshot", "07", 7, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := requireSSODomainChallengeOwnershipVersion(tc.current, tc.expected)
			if tc.allowed != (err == nil) {
				t.Fatalf("ownership snapshot admission = %v", err)
			}
		})
	}
}
