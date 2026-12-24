// Package observationclock judges credential authority observations, stamped
// on the repository's application clock, against database time read inside
// Work.
package observationclock

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// MaximumStampLead bounds how far the application clock may run ahead of
// database time when it stamps an observation. It mirrors
// identity.MaximumStampLead, which this module's go-identity requirement does
// not yet include; replace it at the next go-identity bump.
const MaximumStampLead = 5 * time.Second

// ValidateAtDatabaseTime judges o, stamped on the repository clock, against
// database time now. A host clock leading the database by up to
// MaximumStampLead stamps ReadStartedAt and VerifiedAt after now, so o is
// judged at the later of now and those stamps; its deadline is therefore
// still judged no earlier than database time. A stamp beyond the bound, or
// any Validate failure, returns identity.ForbiddenError.
func ValidateAtDatabaseTime(o organization.CredentialAuthorityObservation, q organization.CredentialAuthorityQuery, now time.Time) error {
	at, ok := JudgingInstant(now, o.ReadStartedAt, o.VerifiedAt)
	if !ok || o.Validate(q, at) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// JudgingInstant returns the later of now and stamps when no stamp is more
// than MaximumStampLead after now. A zero now or stamp, or a stamp beyond the
// bound, reports false. It mirrors identity.DeadlineInstant; replace it at the
// next go-identity bump.
func JudgingInstant(now time.Time, stamps ...time.Time) (time.Time, bool) {
	if now.IsZero() {
		return time.Time{}, false
	}
	at := now
	for _, stamp := range stamps {
		if stamp.IsZero() || stamp.Sub(now) > MaximumStampLead {
			return time.Time{}, false
		}
		if stamp.After(at) {
			at = stamp
		}
	}
	return at, true
}
