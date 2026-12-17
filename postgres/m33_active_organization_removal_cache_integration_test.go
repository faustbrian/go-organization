//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// SI-05 covers the native selected-organization human SESSION path only. No
// invalidation notification is delivered to any retained admission. This does
// not exercise organization-owned keys, OAuth exchange, JWTs or remote caches.
func TestActiveOrganizationMembershipRemovalExpiresWarmSessionAdmissionWithinThirtySeconds(t *testing.T) {
	f := newActiveOrganizationFixture(t)
	target := f.create(t, "si05-selected-session-cache")
	f.installSelectionPreservingPopulatedRows(t)
	f.selectForAuthority(t, f.member, target, "si05-selected-session-cache")
	native := f.native(t, f.pool)
	operations := f.operations(t, f.pool)
	selected, err := operations.GetActiveOrganization(f.ctx, organization.ActiveOrganizationReadRequest{Authentication: f.member, CorrelationID: "si05-current-selection"})
	if err != nil || !selected.Selected || selected.Organization.ID != target || selected.Member.UserID != f.memberID || !selected.Member.Active {
		t.Fatal("genuine password bearer did not select its current organization membership", err)
	}
	removal, err := native.PrepareRemoveMember(f.ctx, organization.MemberRequest{
		Authentication:      f.owner,
		CommandID:           commandID(t),
		OrganizationID:      target,
		OrganizationVersion: selected.Organization.Version,
		UserID:              f.memberID,
		MemberVersion:       selected.Member.Version,
		CorrelationID:       "si05-actual-membership-removal",
	}, "127.0.0.1")
	if err != nil {
		t.Fatal("prepare removal against the exact persisted organization and membership versions", err)
	}
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(f.member.Bearer.Token())
	if err != nil {
		t.Fatal("parse original genuine bearer")
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	request := session.GetRequest{TenantID: f.member.TenantID, Credential: credential}

	// This call bracket uses the real clock. Get enforces its private earliest-
	// read twenty-second bound; its public result exposes only the exact cutoff.
	readStartedAt := time.Now()
	bounded, cancel := context.WithDeadline(f.ctx, readStartedAt.Add(30*time.Second))
	defer cancel()
	original, err := f.sessions.Get(bounded, request)
	readCompletedAt := time.Now()
	if err != nil || !original.Authenticated || original.ValidateAt(time.Now()) != nil {
		t.Fatal("actual selected native session admission", err)
	}
	originalDeadline := original.ValidUntil()
	if readCompletedAt.Before(readStartedAt) || !originalDeadline.After(readCompletedAt) || originalDeadline.After(readCompletedAt.Add(20*time.Second)) {
		t.Fatal("native session evidence did not retain its original at-most-twenty-second bound")
	}
	originalSpec, err := original.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector, err := originalSpec.Authority.Bindings()
	if err != nil || originalSpec.UserID != f.memberID || originalSpec.SessionID != selected.SessionID || originalSpec.Version != selected.SessionVersion || originalSpec.Authentication.Kind != session.AuthenticationVerified || originalSpec.Authentication.Proof.Method != "password" || !vector.Organization.Present || vector.ActiveOrganizationID != string(target) || vector.Organization.Binding.Version != selected.Organization.Version {
		t.Fatal("admission was not the genuine password-selected human session", err)
	}
	assertOriginal := func(got session.GetResult) {
		t.Helper()
		if !got.Authenticated || got.Session != original.Session || !got.ValidUntil().Equal(originalDeadline) {
			t.Fatal("warm reuse or promotion changed the selected session or renewed its original deadline")
		}
	}
	cache, err := f.sessions.CacheAdmission(original, 5*time.Minute)
	if err != nil {
		t.Fatal("warm native admission cache", err)
	}
	copiedCache := cache
	copiedResult := original
	promotedCache := copiedCache
	warmResult := original
	for range 3 {
		warmResult, err = f.sessions.GetCached(bounded, request, promotedCache)
		if err != nil {
			t.Fatal("pre-removal warm selected session reuse", err)
		}
		assertOriginal(warmResult)
		promotedCache, err = f.sessions.CacheAdmission(warmResult, 5*time.Minute)
		if err != nil {
			t.Fatal("pre-removal native cache promotion", err)
		}
	}

	removalStartedAt := time.Now()
	removed, err := native.Execute(bounded, removal)
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native exact-version membership removal did not commit", err)
	}
	after, err := repository.Read(bounded, organization.Query{Operation: organization.RemoveMember, TenantID: f.owner.TenantID, OrganizationID: target, ActorID: f.ownerID, TargetID: f.memberID})
	if err != nil || after.Target.Active || after.Target.UserID != f.memberID || after.Target.Version != selected.Member.Version+1 || after.Organization.Version != selected.Organization.Version+1 {
		t.Fatal("committed native removal did not persist the exact membership tombstone and organization epoch", err)
	}
	if strict, err := f.sessions.Get(bounded, request); err != nil || strict != (session.GetResult{}) {
		t.Fatal("strict primary retained removed selected-organization session authority", err)
	}
	if view, err := operations.GetActiveOrganization(bounded, organization.ActiveOrganizationReadRequest{Authentication: f.member, CorrelationID: "si05-removed-current-selection"}); !errors.Is(err, organization.ErrForbidden) || view != (organization.ActiveOrganizationView{}) {
		t.Fatal("strict active-organization read retained removed membership authority", err)
	}
	if removalStartedAt.Before(readCompletedAt) || originalDeadline.After(removalStartedAt.Add(20*time.Second)) {
		t.Fatal("original read deadline does not bound the actual removal within thirty seconds")
	}

	// Removal and primary checks may consume the remaining window. A successful
	// stale read is required only while both ends of that read precede cutoff.
	for range 3 {
		if !time.Now().Before(originalDeadline) {
			break
		}
		got, err := f.sessions.GetCached(bounded, request, promotedCache)
		if err != nil {
			t.Fatal("warm selected session reuse after removal", err)
		}
		if !time.Now().Before(originalDeadline) {
			if got.ValidateAt(time.Now()) == nil {
				t.Fatal("warm selected authority survived its original cutoff")
			}
			break
		}
		assertOriginal(got)
		warmResult = got
		promoted, err := f.sessions.CacheAdmission(got, 5*time.Minute)
		if !time.Now().Before(originalDeadline) {
			break
		}
		if err != nil {
			t.Fatal("native promotion within original evidence window", err)
		}
		promotedCache = promoted
	}

	// Wait for the native exclusive deadline itself, not an arbitrary sleep or
	// renewed TTL. The test's thirty-second context independently bounds all IO.
	cutoff, stopCutoff := context.WithDeadline(bounded, originalDeadline)
	defer stopCutoff()
	<-cutoff.Done()
	now := time.Now()
	if !errors.Is(cutoff.Err(), context.DeadlineExceeded) || bounded.Err() != nil || now.Before(originalDeadline) {
		t.Fatal("did not reach the original native cutoff within the thirty-second test bound", "now", now, "cutoff", originalDeadline, "cutoff-err", cutoff.Err(), "bounded-err", bounded.Err())
	}
	for _, retained := range []session.GetResult{original, copiedResult, warmResult} {
		if retained.ValidateAt(now) == nil {
			t.Fatal("copied selected-session admission retained authority at its original cutoff")
		}
		if _, err := f.sessions.CacheAdmission(retained, 5*time.Minute); !errors.Is(err, session.ErrUnauthenticated) {
			t.Fatal("expired selected-session evidence was promoted into renewed authority", err)
		}
	}
	for _, retained := range []session.CachedAdmission{cache, copiedCache, promotedCache} {
		if got, err := f.sessions.GetCached(bounded, request, retained); err != nil || got != (session.GetResult{}) {
			t.Fatal("expired cache refresh retained removed selected-organization authority", err)
		}
	}
	if bounded.Err() != nil || time.Since(removalStartedAt) > 30*time.Second {
		t.Fatal("removed selected-organization authority denial exceeded the thirty-second bound")
	}
}
