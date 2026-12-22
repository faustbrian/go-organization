package postgres

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// CommandInput.Descriptor owns this closed selected root schema identity.
const memberRolesCommandSchema = organization.MemberRolesCommandSchema

func memberRolesDescriptor(op organization.Operation) identity.FeatureOperation {
	if op != organization.UpdateMember {
		return identity.FeatureOperation{}
	}
	d := op.Descriptor()
	d.SchemaID = memberRolesCommandSchema
	return d
}

// memberRolesFields maps the frozen set to two exact scalars: the deployed
// dynamic-role fingerprint and the canonical sorted JSON array of role IDs.
func (p *Contributor) memberRolesFields(x organization.CommandInput) ([]identity.FeatureField, error) {
	if p == nil || !p.memberRoles || x.Operation != organization.UpdateMember || x.MemberRoles.Policy != p.config.DynamicRoles.Fingerprint() {
		return nil, organization.ErrInvalidInput
	}
	ids, err := organization.CanonicalMemberRoleIDs(x.MemberRoles.RoleIDs)
	if err != nil || !slices.Equal(ids, x.MemberRoles.RoleIDs) {
		return nil, organization.ErrInvalidInput
	}
	wire, err := json.Marshal(ids)
	if err != nil {
		return nil, organization.ErrInvalidInput
	}
	fields := []identity.FeatureField{text("member-role-policy", x.MemberRoles.Policy), text("member-role-set", string(wire))}
	if x.MemberRoles.Teams {
		teams, err := organization.CanonicalMemberTeamIDs(x.MemberRoles.TeamIDs)
		if err != nil || p.config.Teams.MaximumTeams == 0 || !slices.Equal(teams, x.MemberRoles.TeamIDs) {
			return nil, organization.ErrInvalidInput
		}
		if wire, err = json.Marshal(teams); err != nil {
			return nil, organization.ErrInvalidInput
		}
		fields = append(fields, text("member-team-set", string(wire)))
	} else if x.MemberRoles.TeamIDs != nil {
		return nil, organization.ErrInvalidInput
	}
	return fields, nil
}

// decodeMemberRoles accepts only the canonical encoding memberRolesFields
// produces under the currently deployed dynamic-role policy.
func (p *Contributor) decodeMemberRoles(values map[string]identity.FeatureValue) (organization.MemberRolesInput, error) {
	bad := func() (organization.MemberRolesInput, error) {
		return organization.MemberRolesInput{}, organization.ErrInvalidInput
	}
	policy, set := values["organization.member-role-policy"], values["organization.member-role-set"]
	if p == nil || !p.memberRoles || policy.Kind != identity.FeatureText || policy.Text != p.config.DynamicRoles.Fingerprint() || set.Kind != identity.FeatureText {
		return bad()
	}
	var ids []organization.ID
	if json.Unmarshal([]byte(set.Text), &ids) != nil || ids == nil {
		return bad()
	}
	canonical, err := organization.CanonicalMemberRoleIDs(ids)
	if err != nil || !slices.Equal(canonical, ids) {
		return bad()
	}
	if wire, err := json.Marshal(canonical); err != nil || string(wire) != set.Text {
		return bad()
	}
	out := organization.MemberRolesInput{Policy: policy.Text, RoleIDs: canonical}
	// Presence of the team set is its discriminator; a malformed one never
	// falls back to a role-only update.
	if teams, has := values["organization.member-team-set"]; has {
		var ids []organization.ID
		if p.config.Teams.MaximumTeams == 0 || teams.Kind != identity.FeatureText || json.Unmarshal([]byte(teams.Text), &ids) != nil || ids == nil {
			return bad()
		}
		canonical, err := organization.CanonicalMemberTeamIDs(ids)
		if err != nil || !slices.Equal(canonical, ids) {
			return bad()
		}
		if wire, err := json.Marshal(canonical); err != nil || string(wire) != teams.Text {
			return bad()
		}
		out.Teams, out.TeamIDs = true, canonical
	}
	return out, nil
}

// writeMemberTeams runs after writeMemberRoles in the same Work. Every listed
// team must exist in this organization and is locked. Active memberships of
// the member at its epoch outside the set end; listed teams the member is not
// in at its epoch gain it, within each team's member limit. Every changed
// team's version advances, as for the individual team operations.
func (p *Contributor) writeMemberTeams(ctx context.Context, w kernel.Work, c nativeCommand) error {
	b := c.spec.Binding
	epoch := c.target.Version
	if c.role != c.target.Role {
		epoch++
	}
	wire, err := json.Marshal(c.memberRoles.TeamIDs)
	if err != nil {
		return organization.ErrInvalidInput
	}
	set, member := string(wire), strconv.FormatUint(epoch, 10)
	if len(c.memberRoles.TeamIDs) != 0 {
		var existing int64
		rows, e := w.Query(ctx, `SELECT count(*) FROM (SELECT team_id FROM organization.teams
 WHERE tenant_id=$1 AND organization_id=$2 AND team_id IN (SELECT jsonb_array_elements_text($3::jsonb)) FOR UPDATE) locked`, string(b.TenantID), string(c.org.ID), set)
		if e = one(rows, e, &existing); e != nil {
			return e
		}
		if existing != int64(len(c.memberRoles.TeamIDs)) {
			return identity.ConflictError{}
		}
	}
	// Retained rows of deleted teams are never rewritten: only memberships of
	// teams that still exist are ended.
	if _, e := w.Exec(ctx, `WITH removed AS (
 UPDATE organization.team_memberships SET state='removed',version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' AND organization_member_version=$4::numeric
 AND version<18446744073709551615 AND team_id NOT IN (SELECT jsonb_array_elements_text($5::jsonb))
 AND team_id IN (SELECT team_id FROM organization.teams WHERE tenant_id=$1 AND organization_id=$2) RETURNING team_id)
UPDATE organization.teams t SET version=t.version+1 FROM removed r
 WHERE t.tenant_id=$1 AND t.organization_id=$2 AND t.team_id=r.team_id AND t.version<18446744073709551615`, string(b.TenantID), string(c.org.ID), string(b.UserID), member, set); e != nil {
		return e
	}
	if len(c.memberRoles.TeamIDs) != 0 {
		var full bool
		rows, e := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM jsonb_array_elements_text($4::jsonb) s(team_id)
 WHERE NOT EXISTS(SELECT 1 FROM organization.team_memberships tm WHERE tm.tenant_id=$1 AND tm.organization_id=$2 AND tm.team_id=s.team_id AND tm.user_id=$3 AND tm.state='active' AND tm.organization_member_version=$5::numeric)
 AND (SELECT count(*) FROM organization.team_memberships tm JOIN organization.memberships m USING(tenant_id,organization_id,user_id)
  WHERE tm.tenant_id=$1 AND tm.organization_id=$2 AND tm.team_id=s.team_id AND tm.state='active' AND m.state='active' AND tm.organization_member_version=m.version)>=$6::numeric)`,
			string(b.TenantID), string(c.org.ID), string(b.UserID), set, member, strconv.FormatUint(p.config.Teams.MaximumMembers, 10))
		if e = one(rows, e, &full); e != nil {
			return e
		}
		if full {
			return identity.ForbiddenError{}
		}
		if _, e = w.Exec(ctx, `WITH added AS (
 INSERT INTO organization.team_memberships(tenant_id,organization_id,team_id,user_id,state,version,organization_member_version)
 SELECT $1,$2,s.team_id,$3,'active',1,$4::numeric FROM jsonb_array_elements_text($5::jsonb) s(team_id)
 WHERE NOT EXISTS(SELECT 1 FROM organization.team_memberships tm WHERE tm.tenant_id=$1 AND tm.organization_id=$2 AND tm.team_id=s.team_id AND tm.user_id=$3 AND tm.state='active' AND tm.organization_member_version=$4::numeric)
 ON CONFLICT(tenant_id,organization_id,team_id,user_id) DO UPDATE SET state='active',version=organization.team_memberships.version+1,organization_member_version=EXCLUDED.organization_member_version
 WHERE organization.team_memberships.version<18446744073709551615 RETURNING team_id)
UPDATE organization.teams t SET version=t.version+1 FROM added a
 WHERE t.tenant_id=$1 AND t.organization_id=$2 AND t.team_id=a.team_id AND t.version<18446744073709551615`, string(b.TenantID), string(c.org.ID), string(b.UserID), member, set); e != nil {
			return e
		}
	}
	// Fail closed: among existing teams, the member is in exactly the listed
	// teams at its epoch.
	var exact bool
	rows, e := w.Query(ctx, `SELECT NOT EXISTS(SELECT 1 FROM organization.team_memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' AND organization_member_version=$4::numeric AND team_id NOT IN (SELECT jsonb_array_elements_text($5::jsonb))
 AND team_id IN (SELECT team_id FROM organization.teams WHERE tenant_id=$1 AND organization_id=$2))
 AND (SELECT count(*) FROM organization.team_memberships WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' AND organization_member_version=$4::numeric AND team_id IN (SELECT jsonb_array_elements_text($5::jsonb)))=jsonb_array_length($5::jsonb)`, string(b.TenantID), string(c.org.ID), string(b.UserID), member, set)
	if e = one(rows, e, &exact); e != nil {
		return e
	}
	if !exact {
		return identity.ConflictError{}
	}
	return nil
}

// writeMemberRoles runs after the membership row was updated in the same Work.
// Every listed role must be an active custom role of this organization, locked
// against concurrent deletion. Every other active direct binding of the member
// ends, and exactly the listed roles are bound at the member's epoch: the new
// one after a static-role change, otherwise the unchanged current one, so team
// and provider grants bound to that epoch keep granting.
func (p *Contributor) writeMemberRoles(ctx context.Context, w kernel.Work, c nativeCommand) error {
	b := c.spec.Binding
	epoch := c.target.Version
	if c.role != c.target.Role {
		epoch++
	}
	wire, err := json.Marshal(c.memberRoles.RoleIDs)
	if err != nil {
		return organization.ErrInvalidInput
	}
	set := string(wire)
	if len(c.memberRoles.RoleIDs) != 0 {
		var active int64
		rows, e := w.Query(ctx, `SELECT count(*) FROM (SELECT role_id FROM organization.custom_roles
 WHERE tenant_id=$1 AND organization_id=$2 AND state='active' AND role_id IN (SELECT jsonb_array_elements_text($3::jsonb)) FOR SHARE) locked`, string(b.TenantID), string(c.org.ID), set)
		if e = one(rows, e, &active); e != nil {
			return e
		}
		if active != int64(len(c.memberRoles.RoleIDs)) {
			return identity.ConflictError{}
		}
	}
	if _, e := w.Exec(ctx, `UPDATE organization.role_bindings SET state='removed',version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active' AND version<18446744073709551615
 AND role_id NOT IN (SELECT jsonb_array_elements_text($4::jsonb))`, string(b.TenantID), string(c.org.ID), string(b.UserID), set); e != nil {
		return e
	}
	// Fail closed: a binding the end-others update could not end, such as one
	// already at the maximum version, must not keep granting outside the set.
	var remaining bool
	rows, e := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM organization.role_bindings
 WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND state='active'
 AND role_id NOT IN (SELECT jsonb_array_elements_text($4::jsonb)))`, string(b.TenantID), string(c.org.ID), string(b.UserID), set)
	if e = one(rows, e, &remaining); e != nil {
		return e
	}
	if remaining {
		return identity.ConflictError{}
	}
	if len(c.memberRoles.RoleIDs) == 0 {
		return nil
	}
	n, e := w.Exec(ctx, `INSERT INTO organization.role_bindings(tenant_id,organization_id,role_id,user_id,version,organization_member_version,state)
 SELECT $1,$2,r,$3,1,$4::numeric,'active' FROM jsonb_array_elements_text($5::jsonb) r
 ON CONFLICT(tenant_id,organization_id,role_id,user_id) DO UPDATE SET version=organization.role_bindings.version+1,organization_member_version=EXCLUDED.organization_member_version,state='active'
 WHERE organization.role_bindings.version<18446744073709551615`, string(b.TenantID), string(c.org.ID), string(b.UserID), strconv.FormatUint(epoch, 10), set)
	if e != nil {
		return e
	}
	if n != int64(len(c.memberRoles.RoleIDs)) {
		return identity.ConflictError{}
	}
	return nil
}

// UpdateMemberRoles admits one original key for member.update with an
// explicit custom role set. Every UpdateMember rule applies; the complete
// sorted set is part of the original key's intent, so a retry with another
// set conflicts instead of executing. Network must be the transport's trusted
// canonical full client address.
func (s *OperationService) UpdateMemberRoles(ctx context.Context, r organization.MemberRolesUpdateOperationRequest, network string) (organization.StoreResult, error) {
	if s == nil || s.state == nil || ctx == nil || r.Validate() != nil {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	ids, err := organization.CanonicalMemberRoleIDs(r.DynamicRoleIDs)
	if err != nil {
		return organization.StoreResult{}, err
	}
	wire, err := json.Marshal(ids)
	if err != nil {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	state := s.state()
	if !state.source.participant.memberRoles {
		return organization.StoreResult{}, organization.ErrInvalidInput
	}
	fields := []identity.FeatureField{text("id", string(r.OrganizationID)), text("target", string(r.UserID)), text("role", string(r.Role)), number("version", r.OrganizationVersion), number("member-version", r.MemberVersion), text("member-role-set", string(wire))}
	var teams []organization.ID
	if r.ReplaceTeams {
		if teams, err = organization.CanonicalMemberTeamIDs(r.TeamIDs); err != nil {
			return organization.StoreResult{}, err
		}
		teamWire, err := json.Marshal(teams)
		if err != nil {
			return organization.StoreResult{}, organization.ErrInvalidInput
		}
		fields = append(fields, text("member-team-set", string(teamWire)))
	}
	p := &operationInvocation{state: state, op: organization.UpdateMember, memberRoles: true, prepare: func(ctx context.Context, service *Service, id identity.CommandID) (organization.Command, error) {
		member := organization.MemberRequest{Authentication: r.Authentication, CommandID: id, OrganizationID: r.OrganizationID, UserID: r.UserID, Role: r.Role, OrganizationVersion: r.OrganizationVersion, MemberVersion: r.MemberVersion, CorrelationID: r.CorrelationID}
		if r.ReplaceTeams {
			return service.core.PrepareUpdateMemberRolesAndTeams(ctx, member, ids, teams)
		}
		return service.core.PrepareUpdateMemberRoles(ctx, member, ids)
	}}
	return state.keyedForPrincipal(ctx, r.Authentication.TenantID, r.IdempotencyKey, fields, network, p,
		func(ctx context.Context) (identity.UserID, error) { return state.actor(ctx, r.Authentication) },
		func(ctx context.Context, service *Service, binding identity.CommandBinding) (organization.StoreResult, error) {
			return service.Recover(ctx, r.Authentication, Recovery{Binding: binding})
		})
}

// PrepareUpdateMemberRoles is the direct-Go form of UpdateMemberRoles with a
// caller-allocated command ID, under the same native admission.
func (s *Service) PrepareUpdateMemberRoles(ctx context.Context, r organization.MemberRequest, roleIDs []organization.ID, network string) (PreparedCommand, error) {
	if s == nil || !s.participant.memberRoles {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, err := s.core.PrepareUpdateMemberRoles(ctx, r, roleIDs)
	if err != nil {
		return PreparedCommand{}, err
	}
	return s.prepare(ctx, c, network)
}
