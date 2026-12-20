//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	organization "github.com/faustbrian/go-organization"
)

func TestListTeamsOperationCurrentManagerAndCursor(t *testing.T) {
	f := teamFixture(t)
	tenant := "org-test-basic"
	f.create(t, tenant)
	f.add(t, tenant, "member", organization.RoleMember, 1)
	committedTeam(t, f, createTeam(t, f, tenant, "engineering", 2))
	committedTeam(t, f, createTeam(t, f, tenant, "operations", 3))
	reader, ok := any(slugNativeOperationService(t, f.service)).(teamListOperation)
	if !ok {
		t.Fatal("native operation team list is missing")
	}
	request := organization.TeamReadRequest{Authentication: f.auth(tenant, "owner"), OrganizationID: metadataOrganization, Limit: 1, CorrelationID: "operation-team-list"}
	first, err := reader.ListTeams(f.ctx, request)
	if err != nil || len(first.Teams) != 1 || first.Teams[0].ID != "engineering" || first.NextTeamCursor != "engineering" {
		t.Fatal("manager did not receive bounded first team page", err)
	}
	request.Cursor = first.NextTeamCursor
	last, err := reader.ListTeams(f.ctx, request)
	if err != nil || len(last.Teams) != 1 || last.Teams[0].ID != "operations" || last.NextTeamCursor != "" {
		t.Fatal("exclusive team cursor did not reach final page", err)
	}
	request.Cursor = ""
	for name, authentication := range map[string]organization.Authentication{
		"ordinary member": f.auth(tenant, "member"),
		"nonmember":       f.auth(tenant, "outsider"),
		"foreign tenant":  f.auth("org-test-scope", "owner"),
	} {
		t.Run(name, func(t *testing.T) {
			denied := request
			denied.Authentication = authentication
			view, err := reader.ListTeams(f.ctx, denied)
			if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
				t.Fatal("unauthorized caller received organization-wide teams", err)
			}
		})
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization_sessions.sessions SET state='revoked' WHERE tenant_id=$1 AND user_id='owner'`, tenant); err != nil {
		t.Fatal(err)
	}
	view, err := reader.ListTeams(f.ctx, request)
	if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(view, organization.View{}) {
		t.Fatal("revoked session retained team list access", err)
	}
}
