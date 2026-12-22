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
	return []identity.FeatureField{text("member-role-policy", x.MemberRoles.Policy), text("member-role-set", string(wire))}, nil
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
	return organization.MemberRolesInput{Policy: policy.Text, RoleIDs: canonical}, nil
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
	p := &operationInvocation{state: state, op: organization.UpdateMember, memberRoles: true, prepare: func(ctx context.Context, service *Service, id identity.CommandID) (organization.Command, error) {
		return service.core.PrepareUpdateMemberRoles(ctx, organization.MemberRequest{Authentication: r.Authentication, CommandID: id, OrganizationID: r.OrganizationID, UserID: r.UserID, Role: r.Role, OrganizationVersion: r.OrganizationVersion, MemberVersion: r.MemberVersion, CorrelationID: r.CorrelationID}, ids)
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
