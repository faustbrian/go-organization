package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// The provider JIT and directory membership final checks read database time,
// while the repository stamped the organization observation on its own clock.
// A repository clock up to the maximum stamp lead ahead, or behind, admits it;
// beyond the lead, or at the deadline judged on database time, denies.
func TestMembershipSitesJudgeOrganizationObservationAtDatabaseTime(t *testing.T) {
	owner := providerJITMembershipInput().Owner
	stamped := owner.VerifiedAt
	sites := map[string]func(organization.CredentialAuthorityObservation, time.Time) error{
		"provider JIT membership": func(o organization.CredentialAuthorityObservation, now time.Time) error {
			input := providerJITMembershipInput()
			input.Owner = o
			return judgeProviderJITOwnerAtDatabaseTime(input, now)
		},
		"directory membership": func(o organization.CredentialAuthorityObservation, now time.Time) error {
			input := DirectoryMembershipInput{Source: DirectoryMembershipSource{TenantID: o.TenantID, OrganizationID: o.OrganizationID}, Organization: o}
			return judgeDirectoryMembershipOrganizationAtDatabaseTime(input, now)
		},
	}
	for name, judge := range sites {
		t.Run(name, func(t *testing.T) {
			for _, tc := range []struct {
				name     string
				database time.Time
				admitted bool
			}{
				{"repository clock 2s ahead", stamped.Add(-2 * time.Second), true},
				{"repository clock 100ms behind", stamped.Add(100 * time.Millisecond), true},
				{"repository clock beyond the maximum lead", stamped.Add(-5*time.Second - time.Nanosecond), false},
				{"database at the observation deadline", owner.ValidUntil, false},
			} {
				err := judge(owner, tc.database)
				if tc.admitted && err != nil {
					t.Fatal(tc.name, "refused:", err)
				}
				if !tc.admitted && !errors.As(err, &identity.ForbiddenError{}) {
					t.Fatal(tc.name, "admitted or wrong error:", err)
				}
			}
		})
	}
}
