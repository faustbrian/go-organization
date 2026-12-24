package observationclock

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// The repository stamps an observation on its own clock, while the fence's
// final check reads database time. Database time trailing the stamps within
// MaximumStampLead admits the observation; beyond it, or at the observation's
// deadline judged on database time, the fence denies.
func TestObservationJudgedAtDatabaseTimeWithinTheStampLead(t *testing.T) {
	stamped := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	q := organization.CredentialAuthorityQuery{TenantID: "tenant", OrganizationID: "org"}
	o := organization.CredentialAuthorityObservation{TenantID: "tenant", OrganizationID: "org", Version: 1, CredentialVersion: 1,
		ReadStartedAt: stamped.Add(-50 * time.Millisecond), VerifiedAt: stamped, ValidUntil: stamped.Add(19 * time.Second)}
	for _, tc := range []struct {
		name     string
		database time.Time
		admitted bool
	}{
		{"repository clock 2s ahead of the database", stamped.Add(-2 * time.Second), true},
		{"repository clock 100ms behind the database", stamped.Add(100 * time.Millisecond), true},
		{"repository clock exactly the maximum lead ahead", stamped.Add(-MaximumStampLead), true},
		{"repository clock beyond the maximum lead", stamped.Add(-MaximumStampLead - time.Nanosecond), false},
		{"database at the observation deadline", o.ValidUntil, false},
		{"zero database time", time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAtDatabaseTime(o, q, tc.database)
			if tc.admitted && err != nil {
				t.Fatal("observation refused:", err)
			}
			if !tc.admitted && !errors.As(err, &identity.ForbiddenError{}) {
				t.Fatal("observation admitted or wrong error:", err)
			}
		})
	}
	if err := ValidateAtDatabaseTime(o, organization.CredentialAuthorityQuery{TenantID: "tenant", OrganizationID: "other"}, stamped); !errors.As(err, &identity.ForbiddenError{}) {
		t.Fatal("foreign query admitted:", err)
	}
}

// JudgingInstant refuses a zero reading or a zero stamp even when no stamp
// leads the reading, so the zero guards are exercised on their own.
func TestJudgingInstantRefusesZeroTimes(t *testing.T) {
	stamped := time.Date(2026, time.December, 23, 12, 0, 0, 0, time.UTC)
	if _, ok := JudgingInstant(time.Time{}); ok {
		t.Fatal("zero reading with no stamps admitted")
	}
	if _, ok := JudgingInstant(time.Time{}, time.Time{}); ok {
		t.Fatal("zero reading with a zero stamp admitted")
	}
	if _, ok := JudgingInstant(stamped, time.Time{}); ok {
		t.Fatal("zero stamp admitted")
	}
	if at, ok := JudgingInstant(stamped, stamped.Add(-time.Second)); !ok || !at.Equal(stamped) {
		t.Fatal("stamp behind the reading not judged at the reading", at, ok)
	}
	if at, ok := JudgingInstant(stamped, stamped.Add(MaximumStampLead)); !ok || !at.Equal(stamped.Add(MaximumStampLead)) {
		t.Fatal("stamp at the maximum lead not judged at the stamp", at, ok)
	}
}
