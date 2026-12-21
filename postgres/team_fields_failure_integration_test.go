//go:build integration

package postgres_test

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

func TestNativeTeamFieldsRollbackAndUnknownUseOriginalWork(t *testing.T) {
	f := teamFieldsFixture(t)
	f.create(t, "org-test-basic")
	request := teamFieldsCreateRequest(t, f, 1)
	prepared, err := f.service.PrepareCreateTeamFields(f.ctx, organization.TeamFieldsCreateRequest{CreateTeamRequest: organization.CreateTeamRequest{Authentication: request.Authentication, CommandID: commandID(t), OrganizationID: request.OrganizationID, TeamID: request.TeamID, OrganizationVersion: 1, Name: request.Name, CorrelationID: "team-fields-work"}, SchemaVersion: 1, Fields: request.Fields}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION organization.reject_team_field_effect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic team field rollback'; END $$; CREATE TRIGGER reject_team_field_effect BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION organization.reject_team_field_effect()`); err != nil {
		t.Fatal(err)
	}
	got, err := f.service.Execute(f.ctx, prepared)
	if err == nil || got.Receipt.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("failed mandatory effect did not roll back", err)
	}
	var teams, profiles, values, version int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.teams),(SELECT count(*) FROM organization.team_field_profiles),(SELECT count(*) FROM organization.team_field_values),(SELECT version::integer FROM organization.organizations WHERE tenant_id='org-test-basic')`).Scan(&teams, &profiles, &values, &version); err != nil || teams != 0 || profiles != 0 || values != 0 || version != 1 {
		t.Fatal("team metadata escaped same Work rollback", err, teams, profiles, values, version)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER reject_team_field_effect ON public.identity_outbox_bindings; DROP FUNCTION organization.reject_team_field_effect()`); err != nil {
		t.Fatal(err)
	}
	service, fault := f.lostCommitService(t)
	created, err := slugNativeOperationService(t, service).CreateTeamFields(f.ctx, teamFieldsCreateRequest(t, f, 1), "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selected create after rollback", err)
	}
	update := organization.TeamFieldsUpdateOperationRequest{UpdateTeamOperationRequest: organization.UpdateTeamOperationRequest{Authentication: request.Authentication, IdempotencyKey: teamFieldsKey(t, "team-fields-unknown-update"), OrganizationID: request.OrganizationID, TeamID: request.TeamID, OrganizationVersion: 2, TeamVersion: 1, Name: request.Name, CorrelationID: "team-fields-unknown"}, SchemaVersion: 1, Fields: []identity.AttributeUpdate{{Name: "label", Value: fieldText("unknown-original")}}}
	// Match the existing team original-key fixture: mapping and reservation
	// commit before the third, domain/audit/outbox COMMIT loses its response.
	fault.count.Store(-1)
	fault.armed.Store(true)
	got, err = slugNativeOperationService(t, service).UpdateTeamFields(f.ctx, update, "127.0.0.1")
	if err == nil || !fault.lost.Load() || got.Receipt.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("lost acknowledgement claimed result", err)
	}
	original := got.Receipt.Binding
	for range 2 {
		result, err := slugNativeOperationService(t, f.service).UpdateTeamFields(f.ctx, update, "127.0.0.1")
		if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.Receipt.Binding != original {
			t.Fatal("unknown original-key update did not recover", err)
		}
	}
	view, err := f.service.GetTeamFields(f.ctx, organization.TeamReadRequest{Authentication: request.Authentication, OrganizationID: request.OrganizationID, TeamID: request.TeamID, CorrelationID: "team-fields-unknown-read"})
	if err != nil || view.Team.Version != 2 || view.Organization.Version != 3 || view.Fields[0].Value.Scalar.String != "unknown-original" {
		t.Fatal("unknown recovery lost atomic successor", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization_sessions.sessions SET state='revoked' WHERE tenant_id='org-test-basic' AND user_id='owner'`); err != nil {
		t.Fatal(err)
	}
	if _, err := slugNativeOperationService(t, f.service).UpdateTeamFields(f.ctx, update, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("revoked session disclosed selected original result", err)
	}
}
