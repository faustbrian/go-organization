package organization_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

// Storage is the deliberate unit boundary. Native integration must separately
// prove the existing actor-only effective-role query and primary epoch fences.
type activeRoleRepository struct {
	owner            *policyOwner
	roles            []organization.DynamicRole
	roleQuery        organization.Query
	beforeRoleReturn func()
	roleError        error
}

func (r *activeRoleRepository) Read(ctx context.Context, q organization.Query) (organization.View, error) {
	v, err := r.owner.Read(ctx, q)
	if q.Operation == organization.CheckPermission {
		r.roleQuery = q
		v.DynamicRoles = r.roles
		if r.beforeRoleReturn != nil {
			r.beforeRoleReturn()
		}
		if r.roleError != nil {
			return organization.View{}, r.roleError
		}
	}
	return v, err
}

type activeRoleFixtureState struct {
	service    *organization.Service
	auth       organization.Authentication
	clock      *policyClock
	owner      *policyOwner
	policy     *recordingPolicy
	reader     *policyReader
	repository *activeRoleRepository
}

func newActiveRoleFixture(t *testing.T, roles organization.DynamicRoleConfig) *activeRoleFixtureState {
	t.Helper()
	f := &activeRoleFixtureState{}
	_, f.auth, f.clock, f.owner, f.policy = policyFixtureRepository(t, organization.TeamConfig{}, organization.DomainConfig{}, func(reader *policyReader, owner *policyOwner) organization.Repository {
		f.reader = reader
		f.repository = &activeRoleRepository{owner: owner}
		return f.repository
	}, roles)
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	sessions, err := session.NewOrganizationBearerProfileSessionService(f.reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "organization-test", Clock: f.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}}, []session.AuthenticationKind{session.AuthenticationVerified}, "native-password-organization-v1")
	if err != nil {
		t.Fatal(err)
	}
	f.service, err = organization.NewActiveOrganizationService(sessions, f.repository, f.policy, organization.Config{Clock: f.clock, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 1, MaximumMembers: 100, MaximumPerUser: 100, MaximumPerTenant: 1000, DynamicRoles: roles, ValidateCanonicalID: func(context.Context, organization.ID) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *activeRoleFixtureState) selectOrganization(t *testing.T) {
	t.Helper()
	id, _ := identity.NewCommandID()
	c, err := f.service.PrepareActiveSet(t.Context(), organization.ActiveOrganizationRequest{Authentication: f.auth, CommandID: id, SessionID: "session-a", OrganizationID: "org", CorrelationID: "select-display"})
	if err != nil {
		t.Fatal(err)
	}
	x, _ := c.Input()
	transition, _ := x.ActiveOrganization.Bindings()
	spec, _ := transition.Successor.Bindings()
	f.reader.observation.Session, f.reader.observation.Current = transition.Successor, spec.Authority
}

func (f *activeRoleFixtureState) read(t *testing.T) (organization.ActiveRoleSummary, error) {
	t.Helper()
	return f.service.GetActiveRole(t.Context(), organization.ActiveOrganizationReadRequest{Authentication: f.auth, CorrelationID: "role-display"})
}

func displayRole(id string, statements ...organization.RoleStatement) organization.DynamicRole {
	return organization.DynamicRole{ID: organization.ID(id), OrganizationID: "org", TenantID: "tenant-a", Name: "Display role", Version: 2, Statements: statements}
}

func TestActiveRoleExplicitNoneAndStaticPolicyProvenance(t *testing.T) {
	f := newActiveRoleFixture(t, organization.DynamicRoleConfig{})
	none, err := f.read(t)
	if err != nil || none.Selected || none.SessionID != "session-a" || none.SessionVersion != 1 || none.StaticRole != (organization.StaticRoleDescriptor{}) || len(none.DynamicRoles) != 0 || f.owner.reads != 0 {
		t.Fatal("absence must not invent a role or consult role storage", err)
	}
	f.selectOrganization(t)
	f.owner.view.Actor.Role = organization.RoleMember
	got, err := f.read(t)
	expectedStatic := organization.StaticRoleDescriptor{TenantID: "tenant-a", OrganizationID: "org", Role: organization.RoleMember, PolicyID: "organization", PolicyVersion: 1}
	if err != nil || !got.Selected || got.SessionVersion != 2 || got.StaticRole != expectedStatic || got.OrganizationVersion != 7 || got.MemberVersion != 1 || got.MemberAuthorizationVersion != 1 || got.DynamicPolicyVersion != 0 || len(got.DynamicRoles) != 0 {
		t.Fatalf("current member static descriptor/epochs: %+v %v", got, err)
	}
	if f.policy.last.Request.Action != authorization.Action(organization.ActiveRoleGet) || f.repository.roleQuery.Operation != "" {
		t.Fatal("display must use its distinct action without selecting dynamic storage")
	}
}

func TestActiveRoleRequiresExistingActiveOrganizationProfile(t *testing.T) {
	s, auth, _, _, _ := policyFixture(t)
	got, err := s.GetActiveRole(t.Context(), organization.ActiveOrganizationReadRequest{Authentication: auth, CorrelationID: "unselected-profile"})
	if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(got, organization.ActiveRoleSummary{}) {
		t.Fatal("display must not enable an unselected authentication profile", err)
	}
}

func TestActiveRoleRevalidatesExactSelectionAfterPolicy(t *testing.T) {
	f := newActiveRoleFixture(t, policyRoleConfig())
	f.selectOrganization(t)
	id, _ := identity.NewCommandID()
	clear, err := f.service.PrepareActiveSet(t.Context(), organization.ActiveOrganizationRequest{Authentication: f.auth, CommandID: id, SessionID: "session-a", CorrelationID: "clear-display"})
	if err != nil {
		t.Fatal(err)
	}
	x, _ := clear.Input()
	transition, _ := x.ActiveOrganization.Bindings()
	spec, _ := transition.Successor.Bindings()
	f.policy.beforeReturn = func() {
		f.reader.observation.Session, f.reader.observation.Current = transition.Successor, spec.Authority
	}
	got, err := f.read(t)
	if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(got, organization.ActiveRoleSummary{}) {
		t.Fatal("changed exact session selection must not disclose the prior display", err)
	}
}

func TestActiveRolePreservesExactStatementsAndOwnsSlices(t *testing.T) {
	f := newActiveRoleFixture(t, policyRoleConfig())
	f.selectOrganization(t)
	f.owner.view.Actor.Role = organization.RoleMember
	f.repository.roles = []organization.DynamicRole{displayRole("reader", organization.RoleStatement{PermissionID: "read", ResourceID: "one", Effect: authorization.Allow}, organization.RoleStatement{PermissionID: "read", ResourceID: "one", Effect: authorization.Deny}, organization.RoleStatement{PermissionID: "read", ResourceID: "two", Effect: authorization.Allow})}
	got, err := f.read(t)
	if err != nil || !reflect.DeepEqual(got.DynamicRoles, f.repository.roles) || got.DynamicPolicyVersion != 1 {
		t.Fatalf("display lost role identity, exact resource or deny: %+v %v", got, err)
	}
	q := f.repository.roleQuery
	if q.ActorID != "actor" || q.OrganizationID != "org" || q.TenantID != "tenant-a" || q.TargetID != "" || q.IncludeTeamRoles || q.Operation != organization.CheckPermission {
		t.Fatal("effective roles must use the existing own-member resolver")
	}
	got.DynamicRoles[0].Statements[0].ResourceID = "changed"
	got.DynamicRoles[0].Name = "Changed"
	again, err := f.read(t)
	if err != nil || !reflect.DeepEqual(again.DynamicRoles, f.repository.roles) || again.DynamicRoles[0].Statements[0].ResourceID != "one" {
		t.Fatal("caller mutated retained owner snapshots", err)
	}
}

func TestActiveRoleRejectsStaleOrUnavailableDisplayWithoutPartialData(t *testing.T) {
	for _, variant := range []string{"policy-denied", "member-removed", "organization-changed", "member-changed", "expired", "late-role-read", "unavailable"} {
		t.Run(variant, func(t *testing.T) {
			f := newActiveRoleFixture(t, policyRoleConfig())
			f.selectOrganization(t)
			f.repository.roles = []organization.DynamicRole{displayRole("reader")}
			want := organization.ErrForbidden
			switch variant {
			case "policy-denied":
				f.policy.outcome = authorization.Deny
			case "member-removed":
				f.policy.beforeReturn = func() { f.owner.view.Actor.Active = false }
			case "organization-changed":
				f.policy.beforeReturn = func() { f.owner.view.Organization.Version++ }
			case "member-changed":
				f.policy.beforeReturn = func() { f.owner.view.Actor.Version++ }
			case "expired":
				f.policy.beforeReturn = func() { f.clock.now = f.reader.observation.ValidUntil }
			case "late-role-read":
				f.repository.beforeRoleReturn = func() { f.owner.view.Organization.Version++ }
			case "unavailable":
				f.repository.roleError = organization.ErrUnavailable
				want = organization.ErrUnavailable
			}
			got, err := f.read(t)
			if !errors.Is(err, want) || !reflect.DeepEqual(got, organization.ActiveRoleSummary{}) {
				t.Fatalf("stale display disclosed partial state: %+v %v", got, err)
			}
		})
	}
}

func TestActiveRoleDisplayBoundsNeverTruncate(t *testing.T) {
	for _, variant := range []string{"32-role-identities", "33-role-identities", "128-statements", "129-statements", "duplicate-role", "unknown-statement"} {
		t.Run(variant, func(t *testing.T) {
			config := policyRoleConfig()
			config.MaximumRoles = 100
			f := newActiveRoleFixture(t, config)
			f.selectOrganization(t)
			roleCount, statementCount, allowed := 31, 0, true
			switch variant {
			case "33-role-identities":
				roleCount, allowed = 32, false
			case "128-statements":
				roleCount, statementCount = 2, 128
			case "129-statements":
				roleCount, statementCount, allowed = 3, 129, false
			case "duplicate-role", "unknown-statement":
				roleCount, allowed = 2, false
			}
			for i := 0; i < roleCount; i++ {
				role := displayRole(fmt.Sprintf("custom-%02d", i))
				for j := 0; j < statementCount/roleCount; j++ {
					role.Statements = append(role.Statements, organization.RoleStatement{PermissionID: "read", ResourceID: authorization.ResourceID(fmt.Sprintf("document-%02d", j)), Effect: authorization.Allow})
				}
				f.repository.roles = append(f.repository.roles, role)
			}
			if variant == "duplicate-role" {
				f.repository.roles[1].ID = f.repository.roles[0].ID
			}
			if variant == "unknown-statement" {
				f.repository.roles[0].Statements = []organization.RoleStatement{{PermissionID: "unknown", ResourceID: "one", Effect: authorization.Allow}}
			}
			got, err := f.read(t)
			if allowed {
				if err != nil || !reflect.DeepEqual(got.DynamicRoles, f.repository.roles) {
					t.Fatal("valid complete bounded summary rejected or truncated", err)
				}
			} else if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(got, organization.ActiveRoleSummary{}) {
				t.Fatal("incomplete or over-limit summary returned as success", err)
			}
		})
	}
}
