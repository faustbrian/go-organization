package postgres

import organization "github.com/faustbrian/go-organization"

func invitationListStatement(q organization.InvitationQuery) (string, []any, error) {
	arguments := []any{string(q.TenantID), string(q.OrganizationID), string(q.Cursor), int32(q.Limit + 1)}
	const page = ` WHERE tenant_id=$1 AND organization_id=$2 AND invitation_id>$3 COLLATE "C"`
	const order = ` ORDER BY invitation_id COLLATE "C" LIMIT $4`
	if len(q.Statuses) == 0 {
		if !q.StatusAt.IsZero() {
			return "", nil, organization.ErrInvalidInput
		}
		return invitationSelect + page + order, arguments, nil
	}
	if len(q.Statuses) > 5 || q.StatusAt.IsZero() {
		return "", nil, organization.ErrInvalidInput
	}
	names := make([]string, 0, len(q.Statuses))
	var seen uint8
	for _, status := range q.Statuses {
		if status < organization.InvitationPending || status > organization.InvitationRejected || seen&(1<<status) != 0 {
			return "", nil, organization.ErrInvalidInput
		}
		seen |= 1 << status
		switch status {
		case organization.InvitationPending:
			names = append(names, "pending")
		case organization.InvitationAccepted:
			names = append(names, "accepted")
		case organization.InvitationExpired:
			names = append(names, "expired")
		case organization.InvitationCancelled:
			names = append(names, "cancelled")
		case organization.InvitationRejected:
			names = append(names, "rejected")
		}
	}
	arguments = append(arguments, q.StatusAt.UTC(), names)
	// The root's one trusted page cutoff also drives its returned projection.
	// Filtering after LIMIT would invent EOF or discard a valid continuation.
	const status = ` AND (CASE WHEN state='pending' AND expires_at<=$5::timestamptz THEN 'expired' ELSE state END)=ANY($6::text[])`
	return invitationSelect + page + status + order, arguments, nil
}
