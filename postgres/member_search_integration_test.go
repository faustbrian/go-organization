//go:build integration

package postgres_test

import (
	"encoding/base64"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// This controlled native fixture proves storage selection, not human sign-in.
// The dedicated Reference consumer establishes genuine signup/session admission.
func memberSearchNativeFixture(t *testing.T) (*orgFixture, *organizationpg.Repository) {
	t.Helper()
	f := newOrgFixtureWithIdentities(t, []identity.TenantID{"org-test-basic", "org-test-scope"}, nil)
	f.create(t, "org-test-basic")
	f.create(t, "org-test-scope")
	f.add(t, "org-test-basic", "member", organization.RoleMember, 1)
	for _, tenant := range []string{"org-test-basic", "org-test-scope"} {
		users := []string{"foreign-only"}
		if tenant == "org-test-basic" {
			users = []string{"aaa", "Member-C", "member-A%_é", "member-B%_é", "member-e\u0301", "member-é"}
		}
		for _, user := range users {
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, tenant, user); err != nil {
				t.Fatal("install controlled structural search subject", err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES($1,$2,$3,'member','active',1,1)`, tenant, string(metadataOrganization), user); err != nil {
				t.Fatal("install controlled searchable membership", err)
			}
		}
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations o SET member_count=(SELECT count(*) FROM organization.memberships m WHERE m.tenant_id=o.tenant_id AND m.organization_id=o.organization_id AND m.state='active') WHERE tenant_id=$1`, tenant); err != nil {
			t.Fatal(err)
		}
	}
	r, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return f, r
}

func TestMemberSearchNativeLiteralPredicateBeforeKeysetLimit(t *testing.T) {
	f, repository := memberSearchNativeFixture(t)
	for _, tc := range []struct {
		name, search string
		want         []identity.UserID
	}{
		{"sparse", "member-", []identity.UserID{"member-A%_é", "member-B%_é", "member-e\u0301", "member-é"}},
		{"literal-pattern", "%_", []identity.UserID{"member-A%_é", "member-B%_é"}},
		{"case", "Member", []identity.UserID{"Member-C"}},
		{"composed", "é", []identity.UserID{"member-A%_é", "member-B%_é", "member-é"}},
		{"decomposed", "e\u0301", []identity.UserID{"member-e\u0301"}},
		{"no-rewrite", " member- ", nil},
		{"foreign-user", "foreign-only", nil},
		{"no-match", "absent", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := organization.Query{Operation: organization.ListMembers, TenantID: "org-test-basic", ActorID: "owner", OrganizationID: metadataOrganization, Search: tc.search, Limit: 1}
			var got []identity.UserID
			for range 10 {
				page, err := repository.Read(f.ctx, q)
				if err != nil || len(page.Members) > 1 {
					t.Fatal("bounded native search page", err)
				}
				for _, member := range page.Members {
					got = append(got, member.UserID)
				}
				if page.NextCursor == "" {
					break
				}
				q.Cursor = page.NextCursor
			}
			if !sort.SliceIsSorted(got, func(i, j int) bool { return got[i] < got[j] }) || !reflect.DeepEqual(got, tc.want) {
				t.Fatal("literal native predicate did not precede the keyset limit")
			}
		})
	}
	q := organization.Query{Operation: organization.ListMembers, TenantID: "org-test-basic", ActorID: "member", OrganizationID: metadataOrganization, Search: "member-", Limit: 200}
	if page, err := repository.Read(f.ctx, q); err != nil || len(page.Members) != 4 {
		t.Fatal("selected search invented an owner-only restriction or rejected catalog200", err)
	}
	q.ActorID = "outsider"
	if page, err := repository.Read(f.ctx, q); err == nil || len(page.Members) != 0 {
		t.Fatal("nonmember obtained a native search projection")
	}
	q.ActorID, q.TenantID, q.Search = "owner", "org-test-scope", "member-"
	if page, err := repository.Read(f.ctx, q); err != nil || len(page.Members) != 0 {
		t.Fatal("same organization ID crossed tenant isolation", err)
	}
	for _, search := range []string{strings.Repeat("x", 129), "\xff", "bad\x00query"} {
		q.Search = search
		if page, err := repository.Read(f.ctx, q); !errors.Is(err, organization.ErrInvalidInput) || len(page.Members) != 0 {
			t.Fatal("native trust boundary accepted malformed search", err)
		}
	}
	q.Search, q.Operation, q.Limit = "member-", organization.Get, 0
	if _, err := repository.Read(f.ctx, q); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("native non-list operation ignored list-only search", err)
	}
}

func TestMemberSearchNativeLegacyFramedIDRoundTrip(t *testing.T) {
	f, _ := memberSearchNativeFixture(t)
	var frame [34]byte
	frame[0], frame[33] = 1, 'a'
	imported := identity.UserID("member-search-v1." + base64.RawURLEncoding.EncodeToString(frame[:]))
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('org-test-basic',$1,'active',1)`, string(imported)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES('org-test-basic',$1,$2,'member','active',1,1)`, string(metadataOrganization), string(imported)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET member_count=member_count+1 WHERE tenant_id='org-test-basic' AND organization_id=$1`, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	request := organization.ReadRequest{Authentication: f.auth("org-test-basic", "owner"), OrganizationID: metadataOrganization, Cursor: "member-r", Limit: 1, CorrelationID: "legacy-framed-id"}
	first, err := f.service.ListMembers(f.ctx, request)
	if err != nil || len(first.Members) != 1 || first.Members[0].UserID != imported || first.NextCursor != imported {
		t.Fatal("native legacy page did not return the exact imported cursor", err)
	}
	request.Cursor = first.NextCursor
	if second, err := f.service.ListMembers(f.ctx, request); err != nil || len(second.Members) != 1 || second.Members[0].UserID != "member-é" {
		t.Fatal("native legacy cursor could not round trip past an imported framed ID", err)
	}
	request.Search, request.Cursor = "member-", ""
	selected, err := f.service.ListMembers(f.ctx, request)
	if err != nil || len(selected.Members) != 1 || selected.NextCursor == "" {
		t.Fatal("native selected search continuation unavailable", err)
	}
	request.Cursor = selected.NextCursor
	if second, err := f.service.ListMembers(f.ctx, request); err != nil || len(second.Members) != 1 || second.Members[0].UserID != "member-B%_é" {
		t.Fatal("new selected locator did not preserve native UserID paging", err)
	}
	request.Search = "member-A"
	if page, err := f.service.ListMembers(f.ctx, request); !errors.Is(err, organization.ErrInvalidInput) || len(page.Members) != 0 {
		t.Fatal("new selected locator crossed its original literal query", err)
	}
}
