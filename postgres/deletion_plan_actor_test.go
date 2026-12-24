package postgres

import (
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Only actors that fit the kernel's SafeID audit attribute can retain a
// plan, since the plan's actor becomes the admission's audit attribute.
func TestDeletionPlanRetainerMustBeAuditSafe(t *testing.T) {
	for _, actor := range []identity.UserID{"01ARZ3NDEKTSV4RRFFQ69G5FB1", "owner_1-a", identity.UserID(strings.Repeat("a", 64))} {
		if !auditSafeActor(actor) {
			t.Fatal("audit-safe actor refused", actor)
		}
	}
	for _, actor := range []identity.UserID{"", identity.UserID(strings.Repeat("a", 65)), "user@example.test", "two words", "dotted.id", "ünicode"} {
		if auditSafeActor(actor) {
			t.Fatal("non-audit-safe actor admitted", actor)
		}
	}
}
