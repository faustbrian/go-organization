package organization

import (
	"context"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
)

// MemberRolesCommandSchema is the distinct command schema of member.update
// with an explicit custom role set. Adapters that do not register it reject
// the command rather than drop its role intent.
const MemberRolesCommandSchema = "organization-membership-roles"

// MaximumMemberDynamicRoles bounds the custom roles one member update binds.
// With the static role, a member holds at most 32 roles.
const MaximumMemberDynamicRoles = 31

// MaximumMemberTeams bounds the teams one member update places a member in.
const MaximumMemberTeams = 32

// MemberRolesInput is the frozen custom role set of one member update. Policy
// is the deployed DynamicRoleConfig fingerprint and RoleIDs the sorted, unique
// custom role IDs; an empty set ends every direct custom role of the member.
// The zero value means no set was selected.
//
// Teams selects team replacement: TeamIDs is then the sorted, unique set of
// teams the member belongs to after the update, and an empty set ends every
// team membership. Without Teams, team memberships follow the member epoch.
type MemberRolesInput struct {
	Policy  string
	RoleIDs []ID
	Teams   bool
	TeamIDs []ID
}

// MemberRolesUpdateOperationRequest is member.update with an explicit custom
// role set. The static Role and exact versions keep UpdateMemberOperationRequest
// semantics, except that an unchanged static role is admitted because the set
// itself is the change. DynamicRoleIDs is the complete replacement set of
// direct custom roles; order is irrelevant and duplicates are invalid.
//
// ReplaceTeams additionally selects TeamIDs as the complete replacement set
// of the member's teams; TeamIDs must be empty when it is not selected.
type MemberRolesUpdateOperationRequest struct {
	UpdateMemberOperationRequest
	DynamicRoleIDs []ID
	ReplaceTeams   bool
	TeamIDs        []ID
}

// Validate checks bounded syntax, not catalog membership, authority or keys.
func (r MemberRolesUpdateOperationRequest) Validate() error {
	if r.UpdateMemberOperationRequest.Validate() != nil || !r.ReplaceTeams && len(r.TeamIDs) != 0 {
		return ErrInvalidInput
	}
	if _, err := CanonicalMemberRoleIDs(r.DynamicRoleIDs); err != nil {
		return err
	}
	if r.ReplaceTeams {
		if _, err := CanonicalMemberTeamIDs(r.TeamIDs); err != nil {
			return err
		}
	}
	return nil
}

// CanonicalMemberTeamIDs returns a sorted copy of a team set. It rejects more
// than MaximumMemberTeams entries, unsafe IDs and duplicates.
func CanonicalMemberTeamIDs(ids []ID) ([]ID, error) {
	if len(ids) > MaximumMemberTeams {
		return nil, ErrInvalidInput
	}
	out := slices.Clone(ids)
	slices.Sort(out)
	for i, id := range out {
		if !safeID(string(id)) || i > 0 && out[i-1] == id {
			return nil, ErrInvalidInput
		}
	}
	if out == nil {
		out = []ID{}
	}
	return out, nil
}

// Format redacts the original key and borrowed authentication.
func (MemberRolesUpdateOperationRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.MemberRolesUpdateOperationRequest(redacted)"))
}

// MarshalJSON rejects export of borrowed authentication and the original key.
func (MemberRolesUpdateOperationRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// MarshalText rejects export of borrowed authentication and the original key.
func (MemberRolesUpdateOperationRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// CanonicalMemberRoleIDs returns a sorted copy of a custom role set. It rejects
// more than MaximumMemberDynamicRoles entries, unsafe IDs, static role names
// and duplicates.
func CanonicalMemberRoleIDs(ids []ID) ([]ID, error) {
	if len(ids) > MaximumMemberDynamicRoles {
		return nil, ErrInvalidInput
	}
	out := slices.Clone(ids)
	slices.Sort(out)
	for i, id := range out {
		if !safeID(string(id)) || Role(id).Valid() || i > 0 && out[i-1] == id {
			return nil, ErrInvalidInput
		}
	}
	if out == nil {
		out = []ID{}
	}
	return out, nil
}

// PrepareUpdateMemberRoles freezes a member update that also replaces the
// member's complete set of direct custom roles. It requires enabled dynamic
// roles and keeps every PrepareUpdateMember check, except that an unchanged
// static role is admitted. Preparation writes nothing. The native owner must
// lock the listed active custom roles, end every other direct custom role and
// bind exactly the set in the same command. A set-only update keeps the member
// epoch and advances only the authorization version; a static-role change
// starts a new epoch, which ends team, provider and directory grants.
func (s *Service) PrepareUpdateMemberRoles(ctx context.Context, r MemberRequest, roleIDs []ID) (Command, error) {
	return s.prepareUpdateMemberRoles(ctx, r, roleIDs, false, nil)
}

// PrepareUpdateMemberRolesAndTeams is PrepareUpdateMemberRoles that also
// replaces the member's complete set of teams. It additionally requires enabled
// teams and the AddTeamMember and RemoveTeamMember decisions. The native owner
// must keep or place the member in exactly the listed existing teams at its
// epoch and end every other team membership in the same command.
func (s *Service) PrepareUpdateMemberRolesAndTeams(ctx context.Context, r MemberRequest, roleIDs, teamIDs []ID) (Command, error) {
	return s.prepareUpdateMemberRoles(ctx, r, roleIDs, true, teamIDs)
}

func (s *Service) prepareUpdateMemberRoles(ctx context.Context, r MemberRequest, roleIDs []ID, teams bool, teamIDs []ID) (Command, error) {
	if s == nil || s.config.DynamicRoles.Version == 0 || teams && s.config.Teams.MaximumTeams == 0 || !teams && len(teamIDs) != 0 {
		return Command{}, ErrInvalidInput
	}
	ids, err := CanonicalMemberRoleIDs(roleIDs)
	if err != nil {
		return Command{}, err
	}
	var teamSet []ID
	if teams {
		if teamSet, err = CanonicalMemberTeamIDs(teamIDs); err != nil {
			return Command{}, err
		}
	}
	out, err := s.prepareMemberRoles(ctx, r, UpdateMember, true)
	if err != nil {
		return Command{}, err
	}
	out.state.input.MemberRoles = MemberRolesInput{Policy: s.config.DynamicRoles.Fingerprint(), RoleIDs: ids, Teams: teams, TeamIDs: teamSet}
	out.state.input.Binding.SchemaID = out.state.input.Descriptor().SchemaID
	bounded, cancel := context.WithTimeout(ctx, s.config.MaximumDuration)
	defer cancel()
	if err = s.authorizeMemberRoles(bounded, out.state.input); err != nil {
		return Command{}, err
	}
	return out, nil
}

// authorizeMemberRoles requires, for a role-set update, the same decisions the
// individual direct assignment and revocation operations require, because the
// set can both grant and end custom roles. Static-only commands are unaffected.
func (s *Service) authorizeMemberRoles(ctx context.Context, x CommandInput) error {
	if x.MemberRoles.Policy == "" {
		return nil
	}
	ops := []Operation{AssignDynamicRole, RevokeDynamicRole}
	if x.MemberRoles.Teams {
		ops = append(ops, AddTeamMember, RemoveTeamMember)
	}
	for _, op := range ops {
		if err := s.authorize(ctx, identity.UserID(x.Binding.ActorID), x.Binding.TenantID, x.Organization.ID, x.Organization.Version, op, x.Binding.CorrelationID); err != nil {
			return err
		}
	}
	return nil
}
