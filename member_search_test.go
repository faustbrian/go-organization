package organization_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

type memberSearchRepository struct {
	*policyOwner
	query organization.Query
}

func (r *memberSearchRepository) Read(ctx context.Context, q organization.Query) (organization.View, error) {
	r.query = q
	return r.policyOwner.Read(ctx, q)
}

func memberSearchFixture(t *testing.T) (*organization.Service, organization.ReadRequest, *memberSearchRepository, *recordingPolicy) {
	t.Helper()
	var repository *memberSearchRepository
	s, auth, _, owner, policy := policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(_ *policyReader, owner *policyOwner) organization.Repository {
		repository = &memberSearchRepository{policyOwner: owner}
		return repository
	})
	member := owner.view.Target
	member.UserID = "member-a"
	owner.view.Members, owner.view.NextCursor = []organization.Member{member}, member.UserID
	return s, organization.ReadRequest{Authentication: auth, OrganizationID: "org", Search: "member-", Limit: 1, CorrelationID: "member-search"}, repository, policy
}

func TestMemberSearchBindsLiteralQueryToCurrentActorAndContinuation(t *testing.T) {
	s, request, repository, _ := memberSearchFixture(t)
	page, err := s.ListMembers(t.Context(), request)
	if err != nil || len(page.Members) != 1 || repository.query.Search != "member-" || page.NextCursor == "member-a" || page.NextCursor == "" {
		t.Fatal("selected search was not applied with an opaque continuation", err)
	}
	for _, variant := range []string{"query", "removed", "organization"} {
		changed := request
		changed.Cursor = page.NextCursor
		switch variant {
		case "query":
			changed.Search = "Member-"
		case "removed":
			changed.Search = ""
		case "organization":
			changed.OrganizationID = "other"
		}
		before := repository.reads
		if out, err := s.ListMembers(t.Context(), changed); !errors.Is(err, organization.ErrInvalidInput) || len(out.Members) != 0 || repository.reads != before {
			t.Fatal("search continuation crossed its original literal query or scope", variant, err)
		}
	}
	request.Cursor = page.NextCursor
	repository.view.Members[0].UserID, repository.view.NextCursor = "member-b", ""
	if page, err := s.ListMembers(t.Context(), request); err != nil || len(page.Members) != 1 || repository.query.Cursor != "member-a" || page.NextCursor != "" {
		t.Fatal("same literal query did not resume native UserID order", err)
	}
}

func TestMemberSearchDoesNotRewriteUTF8WhitespaceOrPatternCharacters(t *testing.T) {
	for _, search := range []string{"Member", "%_\\", "é", "e\u0301", " padded ", strings.Repeat("x", 128)} {
		s, request, repository, _ := memberSearchFixture(t)
		request.Search, request.Limit = search, 200
		repository.view.Members, repository.view.NextCursor = nil, ""
		if page, err := s.ListMembers(t.Context(), request); err != nil || len(page.Members) != 0 || repository.query.Search != search || repository.query.Limit != 200 {
			t.Fatal("search was normalized, reinterpreted or lost its catalog bound", err)
		}
	}
}

func TestMemberSearchRejectsInvalidInputAndUnsupportedGetBeforeRead(t *testing.T) {
	for _, search := range []string{strings.Repeat("x", 129), strings.Repeat("é", 65), "bad\x00query", "\xff"} {
		s, request, repository, _ := memberSearchFixture(t)
		request.Search = search
		if page, err := s.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) || len(page.Members) != 0 || repository.reads != 0 {
			t.Fatal("invalid search reached current metadata", err)
		}
	}
	s, request, repository, _ := memberSearchFixture(t)
	request.Limit = 201
	if _, err := s.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) || repository.reads != 0 {
		t.Fatal("selected search exceeded the catalog page ceiling", err)
	}
	request.Limit = 0
	if _, err := s.Get(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) || repository.reads != 0 {
		t.Fatal("Get silently ignored list-only search", err)
	}
}

func TestMemberSearchWithholdsNonmatchingOrPolicyDeniedProjection(t *testing.T) {
	for _, variant := range []string{"not-matching", "case-mismatch", "nonmember", "foreign", "policy"} {
		s, request, repository, policy := memberSearchFixture(t)
		switch variant {
		case "not-matching":
			repository.view.Members[0].UserID, repository.view.NextCursor = "unrelated", "unrelated"
		case "case-mismatch":
			repository.view.Members[0].UserID, repository.view.NextCursor = "Member-a", "Member-a"
		case "nonmember":
			repository.view.Actor.Active = false
		case "foreign":
			repository.view.Organization.TenantID = "foreign"
		case "policy":
			policy.outcome = authorization.Deny
		}
		if page, err := s.ListMembers(t.Context(), request); err == nil || len(page.Members) != 0 || page.NextCursor != "" || page.Organization.ID != "" {
			t.Fatal("search released a denied or unrelated primary projection", variant)
		}
	}
}

func TestMemberSearchEmptyRetainsRawCursorAndLegacyPageBound(t *testing.T) {
	s, request, repository, _ := memberSearchFixture(t)
	request.Search, request.Cursor = "", "member-search-v1.legacy"
	repository.view.Members[0].UserID, repository.view.NextCursor = "zz-member", "zz-member"
	page, err := s.ListMembers(t.Context(), request)
	if err != nil || repository.query.Search != "" || repository.query.Cursor != request.Cursor || page.NextCursor != "zz-member" {
		t.Fatal("empty search changed legacy raw UserID paging", err)
	}
	request.Limit = 200
	if _, err := s.ListMembers(t.Context(), request); !errors.Is(err, organization.ErrInvalidInput) {
		t.Fatal("empty search changed legacy page ceiling", err)
	}
}

func legacySearchFramedUserID() identity.UserID {
	var frame [34]byte
	frame[0], frame[33] = 1, 'a'
	return identity.UserID("member-search-v1." + base64.RawURLEncoding.EncodeToString(frame[:]))
}

func assertLegacySearchFramedIDRoundTrip(t *testing.T, owner *policyOwner, list func(identity.UserID) (organization.View, error)) {
	t.Helper()
	imported := legacySearchFramedUserID()
	member := owner.view.Target
	member.UserID = imported
	owner.view.Members, owner.view.NextCursor = []organization.Member{member}, imported
	first, err := list("")
	if err != nil || len(first.Members) != 1 || first.NextCursor != imported {
		t.Fatal("legal imported UserID was not returned as an unchanged legacy cursor", err)
	}
	owner.view.Members[0].UserID, owner.view.NextCursor = "zz-member", ""
	if second, err := list(first.NextCursor); err != nil || len(second.Members) != 1 || second.Members[0].UserID != "zz-member" || second.NextCursor != "" {
		t.Fatal("returned legal legacy UserID was mistaken for a search locator", err)
	}
}

func TestMemberSearchLegacyFramedIDRoundTripsBearerAndCookieReaders(t *testing.T) {
	t.Run("bearer", func(t *testing.T) {
		service, request, repository, _ := memberSearchFixture(t)
		request.Search = ""
		assertLegacySearchFramedIDRoundTrip(t, repository.policyOwner, func(cursor identity.UserID) (organization.View, error) {
			request.Cursor = cursor
			return service.ListMembers(t.Context(), request)
		})
	})
	t.Run("otp-cookie", func(t *testing.T) {
		service, request, _, _, owner, _ := otpReadFixture(t, identity.IdentifierEmail, false)
		request.Limit = 1
		assertLegacySearchFramedIDRoundTrip(t, owner, func(cursor identity.UserID) (organization.View, error) {
			request.Cursor = cursor
			return service.ListMembers(t.Context(), request)
		})
	})
	t.Run("magic-link-cookie", func(t *testing.T) {
		service, request, _, _, owner, _ := magicLinkReadFixture(t, "")
		request.Limit = 1
		assertLegacySearchFramedIDRoundTrip(t, owner, func(cursor identity.UserID) (organization.View, error) {
			request.Cursor = cursor
			return service.ListMembers(t.Context(), request)
		})
	})
	t.Run("oauth-cookie", func(t *testing.T) {
		service, request, _, _, owner, _ := oauthReadFixture(t, nil)
		request.Limit = 1
		assertLegacySearchFramedIDRoundTrip(t, owner, func(cursor identity.UserID) (organization.View, error) {
			request.Cursor = cursor
			return service.ListMembers(t.Context(), request)
		})
	})
	t.Run("passkey-cookie", func(t *testing.T) {
		service, request, _, _, owner, _ := passkeyReadFixture(t, nil, false)
		request.Limit = 1
		assertLegacySearchFramedIDRoundTrip(t, owner, func(cursor identity.UserID) (organization.View, error) {
			request.Cursor = cursor
			return service.ListMembers(t.Context(), request)
		})
	})
}

func FuzzMemberSearchInputValidation(f *testing.F) {
	for _, seed := range [][2]string{{"member-", ""}, {"é", ""}, {"%_\\", ""}, {"bad\x00query", ""}, {"\xff", ""}, {"", "member-search-v1.legacy"}, {"", string(legacySearchFramedUserID())}, {"member-", "member-search-v1.invalid"}} {
		f.Add(seed[0], seed[1])
	}
	f.Fuzz(func(t *testing.T, search, cursor string) {
		s, request, repository, _ := memberSearchFixture(t)
		request.Search, request.Cursor = search, identity.UserID(cursor)
		repository.view.Members, repository.view.NextCursor = nil, ""
		page, err := s.ListMembers(t.Context(), request)
		invalidSearch := len(search) > 128 || !utf8.ValidString(search) || strings.ContainsRune(search, 0)
		if invalidSearch && (!errors.Is(err, organization.ErrInvalidInput) || repository.reads != 0) {
			t.Fatal("malformed search reached primary storage")
		}
		legalLegacyCursor := cursor == "" || len(cursor) <= 128 && utf8.ValidString(cursor) && strings.IndexFunc(cursor, func(r rune) bool { return r <= ' ' || r == 127 }) < 0
		if search == "" && legalLegacyCursor && err != nil {
			t.Fatal("legal legacy raw UserID acquired search-only cursor semantics", err)
		}
		if err != nil && (page.Organization.ID != "" || len(page.Members) != 0 || page.NextCursor != "") {
			t.Fatal("failed search released a partial projection")
		}
	})
}
