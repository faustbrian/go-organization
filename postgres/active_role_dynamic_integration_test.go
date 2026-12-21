//go:build integration

package postgres_test

import (
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestActiveRolePostgresDynamicResourceEffectDisplay(t *testing.T) {
	f := newActiveOrganizationFixture(t)
	target := f.create(t, "active-role-dynamic-display")
	f.installSelectionPreservingPopulatedRows(t)
	backend, err := migrationpg.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("organization_active_role_dynamic_test")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(organizationpg.DynamicRoleMigrationSource{Version: 7021}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("existing native dynamic-role fixture migration", err)
	}
	roles := customRoleConfig()
	participant, config := selectionOrganizationComposition(t, f.pool, f.sessions, f.profile, f.lookup, f.keys, f.material, roles, nil, nil, true)
	config.Authorization = activeRolePolicy{base: config.Authorization}
	source, err := organizationpg.NewService(participant, config)
	if err != nil {
		t.Fatal(err)
	}
	operations := f.operationsFromSource(t, f.pool, source, config.Authorization)
	initial, err := source.Get(f.ctx, organization.ReadRequest{Authentication: f.owner, OrganizationID: target, CorrelationID: "dynamic-display-before"})
	if err != nil {
		t.Fatal(err)
	}
	roleID, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	statements := []organization.RoleStatement{
		{PermissionID: "document-read", ResourceID: "document-one", Effect: authorization.Allow},
		{PermissionID: "document-read", ResourceID: "document-two", Effect: authorization.Deny},
	}
	created, err := source.PrepareCreateDynamicRole(f.ctx, organization.DynamicRoleRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: target, OrganizationVersion: initial.Organization.Version, RoleID: organization.ID(roleID), Name: "Resource-specific display role", Statements: statements, CorrelationID: "dynamic-display-create"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := source.Execute(f.ctx, created); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("normal synthetic owner role creation", err)
	}
	roleRead := organization.DynamicRoleReadRequest{Authentication: f.owner, OrganizationID: target, RoleID: organization.ID(roleID), TargetUserID: f.memberID, CorrelationID: "dynamic-display-binding"}
	beforeBinding, err := source.GetDynamicRole(f.ctx, roleRead)
	if err != nil || !reflect.DeepEqual(beforeBinding.DynamicRole.Statements, statements) || beforeBinding.RoleBinding.Active {
		t.Fatal("native role fixture must retain exact resource/effect statements", err)
	}
	assignment, err := source.PrepareAssignDynamicRole(f.ctx, organization.RoleBindingRequest{Authentication: f.owner, CommandID: commandID(t), OrganizationID: target, OrganizationVersion: beforeBinding.Organization.Version, RoleID: organization.ID(roleID), RoleVersion: beforeBinding.DynamicRole.Version, UserID: f.memberID, OrganizationMemberVersion: beforeBinding.Target.Version, BindingVersion: beforeBinding.RoleBinding.Version, CorrelationID: "dynamic-display-assign"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := source.Execute(f.ctx, assignment); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("normal synthetic owner role assignment", err)
	}
	bound, err := source.GetDynamicRole(f.ctx, roleRead)
	if err != nil || !bound.RoleBinding.Active || bound.RoleBinding.UserID != f.memberID || !reflect.DeepEqual(bound.DynamicRole.Statements, statements) {
		t.Fatal("existing native owner did not retain the current member binding", err)
	}
	// Select only after the normal role/binding changes advance the organization
	// epoch. No stale selection or synthetic authorization state is substituted.
	f.selectForAuthority(t, f.member, target, "dynamic-display-select")
	r := organization.ActiveOrganizationReadRequest{Authentication: f.member, CorrelationID: "dynamic-display-current"}
	display, err := operations.GetActiveRole(f.ctx, r)
	if err != nil {
		t.Fatal("current native member dynamic display", err)
	}
	static := organization.StaticRoleDescriptor{TenantID: baselineTenant, OrganizationID: target, Role: organization.RoleMember, PolicyID: config.Core.PolicyID, PolicyVersion: config.Core.PolicyVersion}
	if !display.Selected || display.SessionID == "" || display.SessionVersion == 0 || display.StaticRole != static || display.OrganizationVersion != bound.Organization.Version || display.MemberVersion != bound.Target.Version || display.MemberAuthorizationVersion != bound.Target.AuthorizationVersion || display.DynamicPolicyVersion != roles.Version || display.TeamBindingsVersion != 0 {
		t.Fatalf("selected member static/dynamic policy provenance changed: %+v", display)
	}
	if !reflect.DeepEqual(display.DynamicRoles, []organization.DynamicRole{bound.DynamicRole}) || display.DynamicRoles[0].ID != organization.ID(roleID) || !reflect.DeepEqual(display.DynamicRoles[0].Statements, statements) {
		t.Fatal("native display flattened or lost exact role/resource/Allow-Deny statements")
	}
	direct, err := source.GetActiveRole(f.ctx, r)
	if err != nil || !reflect.DeepEqual(direct, display) {
		t.Fatal("native display surfaces disagree on current dynamic statements", err)
	}
}
