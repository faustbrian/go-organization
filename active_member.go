package organization

import "context"

// ActiveMemberGet reads only the current authenticated session's selected member.
const ActiveMemberGet Operation = "identity.organization.member.active-get"

// ActiveMemberView is a current membership snapshot, not an access grant.
// Unselected sessions return Selected false and a zero Member. Session identity
// and version bind this projection to the original authenticated observation.
type ActiveMemberView struct {
	SessionID      string
	SessionVersion uint64
	Selected       bool
	Member         Member
}

// GetActiveMember requires the opt-in active-organization password/bearer
// profile and its exact session selection. It applies member.active-get policy,
// not active-get policy; absence is distinct from denied or unavailable state.
// There is no arbitrary organization, target user or session selector.
func (s *Service) GetActiveMember(ctx context.Context, r ActiveOrganizationReadRequest) (ActiveMemberView, error) {
	v, err := s.getActive(ctx, r, ActiveMemberGet)
	if err != nil {
		return ActiveMemberView{}, err
	}
	return ActiveMemberView{SessionID: v.SessionID, SessionVersion: v.SessionVersion, Selected: v.Selected, Member: v.Member}, nil
}
