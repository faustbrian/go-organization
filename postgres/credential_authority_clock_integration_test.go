//go:build integration

package postgres_test

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// The repository stamps its observation on its own clock and the credential
// fence rechecks it inside Work on database time. A repository clock up to
// the maximum stamp lead ahead of PostgreSQL, or behind it, must commit; an
// observation stamped beyond the lead must not.
func TestCredentialAuthorityFenceJudgesRepositoryClockAgainstDatabaseTime(t *testing.T) {
	for _, tc := range []struct {
		name  string
		clock offsetClock
	}{
		{"repository clock 2s ahead of the database", offsetClock(2 * time.Second)},
		{"repository clock 100ms behind the database", offsetClock(-100 * time.Millisecond)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := roleRetirementFixture(t)
			repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: tc.clock})
			if err != nil {
				t.Fatal(err)
			}
			p.repository = repository
			coordinator, command, plan := roleRetirementNativeCommand(t, f, p)
			result, err := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
			if err != nil || result.Outcome != identity.CommitOutcomeCommitted || p.applyErr != nil || p.finalErr != nil {
				t.Fatal("fence refused an observation within the stamp lead:", err, result.Outcome, "apply", p.applyErr, "final", p.finalErr)
			}
		})
	}
	t.Run("observation stamped beyond the maximum lead", func(t *testing.T) {
		f, p := roleRetirementFixture(t)
		coordinator, command, plan := roleRetirementNativeCommand(t, f, p)
		// The observation guard refuses a clock leading by more than the
		// bound, so shift a real observation's stamps past it and fence with
		// a repository clock that agrees with them.
		const lead = 10 * time.Second
		p.current.ReadStartedAt = p.current.ReadStartedAt.Add(lead)
		p.current.VerifiedAt = p.current.VerifiedAt.Add(lead)
		p.current.ValidUntil = p.current.ValidUntil.Add(lead)
		repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: offsetClock(lead)})
		if err != nil {
			t.Fatal(err)
		}
		p.repository = repository
		result, _ := executeDirectoryTeamNative(f.ctx, coordinator, command, plan)
		fenced := p.applyErr
		if fenced == nil {
			fenced = p.finalErr
		}
		if result.Outcome == identity.CommitOutcomeCommitted || !errors.As(fenced, &identity.ForbiddenError{}) {
			t.Fatal("fence admitted an observation beyond the stamp lead:", result.Outcome, "apply", p.applyErr, "final", p.finalErr)
		}
	})
}

// Directory membership grants recheck the original organization observation
// on database time inside Work (requireDirectoryMembershipDeadline); the
// repository stamped it on its own clock. The update's preflight is judged at
// the repository clock's reading, which is what time.Now reads in production.
func TestDirectoryMembershipWorkJudgesRepositoryClockAgainstDatabaseTime(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lead     time.Duration
		admitted bool
	}{
		{"repository clock 2s ahead of the database", 2 * time.Second, true},
		{"repository clock 100ms behind the database", -100 * time.Millisecond, true},
		{"observation stamped beyond the maximum lead", 10 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tenant = "org-test-basic"
			f := newOrgFixture(t, organizationpg.CredentialAuthorityMigrationSource{Version: 305}, organizationpg.DirectoryMembershipMigrationSource{Version: 306})
			f.create(t, tenant)
			app := offsetClock(tc.lead)
			store, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: app})
			if err != nil {
				t.Fatal(err)
			}
			// The observation guard refuses a clock leading by more than the
			// bound, so beyond it observe on database-aligned time and shift
			// the stamps before the update and command bind them.
			observer := store
			if !tc.admitted {
				if observer, err = organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second}); err != nil {
					t.Fatal(err)
				}
			}
			source := organizationpg.DirectoryMembershipSource{TenantID: tenant, OrganizationID: metadataOrganization, UserID: "member", ProviderID: "provider-one", ConnectionID: "connection-one", ResourceID: "resource-one"}
			observed, err := observer.ObserveDirectoryMembership(f.ctx, source)
			if err != nil {
				t.Fatal("observe exact source and canonical member", err)
			}
			org, err := observer.ObserveCredentialAuthority(f.ctx, organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization})
			if err != nil {
				t.Fatal(err)
			}
			if !tc.admitted {
				org.ReadStartedAt, org.VerifiedAt, org.ValidUntil = org.ReadStartedAt.Add(tc.lead), org.VerifiedAt.Add(tc.lead), org.ValidUntil.Add(tc.lead)
			}
			input := organizationpg.DirectoryMembershipInput{Source: source, ActorID: "directory-service", User: identity.User{TenantID: tenant, ID: source.UserID, Status: identity.StatusActive, Version: 1}, Organization: org,
				MemberVersion: observed.Member.Version, MemberAuthorizationVersion: observed.Member.AuthorizationVersion, ExpectedVersion: observed.ContributionVersion,
				Action: organizationpg.DirectoryMembershipGrant, MaximumMembers: 20, MaximumPerUser: 10}
			p := &directoryMembershipWorkOwner{repository: store}
			c, command, plan := directoryMembershipNativeWorkWith(t, f, p, input, func(i organizationpg.DirectoryMembershipInput) (organizationpg.DirectoryMembershipUpdate, error) {
				return organizationpg.NewDirectoryMembershipUpdateAt(i, app.Now().UTC())
			})
			got, err := executeDirectoryTeamNative(f.ctx, c, command, plan)
			if tc.admitted && (err != nil || got.Outcome != identity.CommitOutcomeCommitted) {
				t.Fatal("directory grant refused an observation within the stamp lead:", got.Outcome, err)
			}
			if !tc.admitted && (got.Outcome == identity.CommitOutcomeCommitted || !errors.As(err, &identity.ForbiddenError{})) {
				t.Fatal("directory grant admitted an observation beyond the stamp lead:", got.Outcome, err)
			}
		})
	}
}

// SAML JIT membership rechecks the owner observation on database time inside
// the original Work; the repository stamped it on its own clock.
func TestSAMLProviderJITMembershipJudgesRepositoryClockAgainstDatabaseTime(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		clock      offsetClock
	}{
		{"repository clock 2s ahead of the database", "ahead", offsetClock(2 * time.Second)},
		{"repository clock 100ms behind the database", "behind", offsetClock(-100 * time.Millisecond)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tenant identity.TenantID = "org-test-saml-jit"
			f := newOrgFixtureWithIdentities(t, []identity.TenantID{tenant}, []identity.UserID{"owner"}, organizationpg.CredentialAuthorityMigrationSource{Version: 305})
			f.create(t, string(tenant))
			samlJITMembershipHistory(t, f)
			directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			domain, err := kernel.NewSSOSAMLJITDomain(directory, kernel.SSOSAMLJITDomainConfig{ComparisonProfile: "canonical-email-v1", CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {11}}})
			if err != nil {
				t.Fatal(err)
			}
			repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: tc.clock})
			if err != nil {
				t.Fatal(err)
			}
			_, intent := samlJITIntent(tenant, "clock-"+tc.mode)
			owner := &samlJITMembershipOwner{domain: domain, repository: repository, intent: intent}
			coordinator, plan := samlJITMembershipCommand(t, f, directory, owner)
			if result, err := coordinator.ExecutePreparedFeature(f.ctx, owner.original, plan); err != nil || result.Outcome != identity.CommitOutcomeCommitted || !owner.joined {
				t.Fatal("SAML JIT membership refused an observation within the stamp lead:", result.Outcome, err)
			}
		})
	}
}
