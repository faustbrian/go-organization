//go:build integration

package postgres_test

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestSSODirectorySourceSuccessorChainAnchorsOriginalUserPrefix(t *testing.T) {
	f := newDirectorySuccessorFixture(t)
	original, first := f.commit(t, f.source, false)
	other := f.source
	other.UserID, other.ResourceID = "second", "second-resource"
	_, middle := f.commit(t, other, false)
	_, last := f.commit(t, f.source, true)
	children := make([]organizationpg.DirectorySourceCommittedChild, 3)
	for i, entry := range []struct {
		source  organizationpg.DirectoryMembershipSource
		receipt identity.CommandResult
	}{{f.source, first}, {other, middle}, {f.source, last}} {
		child, err := organizationpg.NewDirectoryMembershipCommittedChild(entry.source, f.recoverReceipt(t, entry.receipt.Binding))
		if err != nil {
			t.Fatal(err)
		}
		children[i] = child
	}
	current := f.authorizedCurrentOwner(t)
	restarted, err := organizationpg.NewRepository(f.fixture.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	f.store = restarted
	want := original
	want.Version = current.Version
	if got, err := f.store.RecoverSSODirectorySourceSuccessorChain(f.fixture.ctx, original, current, children); err != nil || got != want {
		t.Fatal("original User prefix did not preserve all original facts except Version", err)
	}
	for _, mode := range []string{"bogus-anchor", "omitted-first", "omitted-middle", "swapped", "duplicate", "empty", "over-bound", "expired-original", "expired-current", "credential", "partition"} {
		t.Run(mode, func(t *testing.T) {
			start, end := original, current
			changed := append([]organizationpg.DirectorySourceCommittedChild(nil), children...)
			switch mode {
			case "bogus-anchor":
				start.Version++
				if err := f.store.ValidateDirectorySourceSuccessorChain(f.fixture.ctx, end, changed); err != nil {
					t.Fatal("legacy fresh comparison must remain valid independently of original anchor", err)
				}
			case "omitted-first":
				changed = changed[1:]
			case "omitted-middle":
				changed = []organizationpg.DirectorySourceCommittedChild{changed[0], changed[2]}
			case "swapped":
				changed[0], changed[1] = changed[1], changed[0]
			case "duplicate":
				changed[1] = changed[0]
			case "empty":
				changed = nil
			case "over-bound":
				changed = make([]organizationpg.DirectorySourceCommittedChild, 1001)
			case "expired-original":
				start.ReadStartedAt = start.ReadStartedAt.Add(-time.Minute)
				start.VerifiedAt = start.VerifiedAt.Add(-time.Minute)
				start.ValidUntil = start.ValidUntil.Add(-time.Minute)
			case "expired-current":
				end.ReadStartedAt = end.ReadStartedAt.Add(-time.Minute)
				end.VerifiedAt = end.VerifiedAt.Add(-time.Minute)
				end.ValidUntil = end.ValidUntil.Add(-time.Minute)
			case "credential":
				start.CredentialVersion++
			case "partition":
				start.OrganizationID = "another-organization"
			}
			if got, err := f.store.RecoverSSODirectorySourceSuccessorChain(f.fixture.ctx, start, end, changed); err == nil || got != (organization.CredentialAuthorityObservation{}) {
				t.Fatal("unproven continuation returned original authority", err)
			}
		})
	}
	if got, err := f.store.RecoverManagedSCIMDirectorySuccessorChain(f.fixture.ctx, original, current, children); err == nil || got != (organization.CredentialAuthorityObservation{}) {
		t.Fatal("managed continuation accepted ordinary SSO children", err)
	}
	f.fixture.add(t, string(f.source.TenantID), "outsider", organization.RoleMember, current.Version)
	ahead := f.authorizedCurrentOwner(t)
	for _, end := range []organization.CredentialAuthorityObservation{current, ahead} {
		if got, err := f.store.RecoverSSODirectorySourceSuccessorChain(f.fixture.ctx, original, end, children); err == nil || got != (organization.CredentialAuthorityObservation{}) {
			t.Fatal("continuation absorbed an unrelated organization change", err)
		}
	}
}

func TestSSODirectorySourceSuccessorChainAcceptsAuthenticatedRolePrefix(t *testing.T) {
	f := newDirectoryTeamRoleSuccessorFixture(t)
	original, grant := f.commit(t, f.source, true)
	_, withdrawal := f.commit(t, f.source, false)
	reader := directorySuccessorFixture{fixture: f.fixture, store: f.owner.repository}
	first, err := organizationpg.NewDirectoryTeamRoleCommittedChild(f.source, reader.recoverReceipt(t, grant.Binding))
	if err != nil {
		t.Fatal(err)
	}
	last, err := organizationpg.NewDirectoryTeamRoleCommittedChild(f.source, reader.recoverReceipt(t, withdrawal.Binding))
	if err != nil {
		t.Fatal(err)
	}
	current, err := f.owner.repository.ObserveCredentialAuthority(f.fixture.ctx, organization.CredentialAuthorityQuery{TenantID: original.TenantID, OrganizationID: original.OrganizationID})
	if err != nil {
		t.Fatal(err)
	}
	want := original
	want.Version = current.Version
	if got, err := f.owner.repository.RecoverSSODirectorySourceSuccessorChain(f.fixture.ctx, original, current, []organizationpg.DirectorySourceCommittedChild{first, last}); err != nil || got != want {
		t.Fatal("authenticated original role prefix did not continue unchanged", err)
	}
}

func TestSSODirectorySourceSuccessorChainRetainsContributionOnlyVersion(t *testing.T) {
	f := newDirectorySuccessorFixture(t)
	_, _ = f.commit(t, f.source, false)
	overlap := f.source
	overlap.ConnectionID, overlap.ResourceID = "overlapping-connection", "overlapping-resource"
	original, receipt := f.commit(t, overlap, false)
	child, err := organizationpg.NewDirectoryMembershipCommittedChild(overlap, f.recoverReceipt(t, receipt.Binding))
	if err != nil {
		t.Fatal(err)
	}
	current := f.authorizedCurrentOwner(t)
	if current.Version != original.Version {
		t.Fatal("additional source unexpectedly changed effective organization membership")
	}
	if got, err := f.store.RecoverSSODirectorySourceSuccessorChain(f.fixture.ctx, original, current, []organizationpg.DirectorySourceCommittedChild{child}); err != nil || got != original {
		t.Fatal("contribution-only continuation changed original authority", err)
	}
}

func TestSSODirectorySourceSuccessorChainRejectsManagedChildren(t *testing.T) {
	f := newManagedSCIMSuccessorFixture(t)
	_, _ = f.commit(t, f.source, false)
	original, receipt, _ := commitManagedSCIMSuccessor(t, f, f.source)
	child, err := organizationpg.NewManagedSCIMDirectoryCommittedChild(f.source, receipt)
	if err != nil {
		t.Fatal(err)
	}
	current := f.authorizedCurrentOwner(t)
	if err := f.store.ValidateDirectorySourceSuccessorChain(f.fixture.ctx, current, []organizationpg.DirectorySourceCommittedChild{child}); err != nil {
		t.Fatal("fixture managed child lacks valid durable effect", err)
	}
	if got, err := f.store.RecoverSSODirectorySourceSuccessorChain(f.fixture.ctx, original, current, []organizationpg.DirectorySourceCommittedChild{child}); err == nil || got != (organization.CredentialAuthorityObservation{}) {
		t.Fatal("SSO continuation accepted managed SCIM evidence", err)
	}
}
