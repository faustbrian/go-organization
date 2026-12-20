package postgres

import (
	"strings"
	"unicode/utf8"

	organization "github.com/faustbrian/go-organization"
)

func validMemberSearchQuery(q organization.Query) bool {
	if len(q.Search) > 128 || !utf8.ValidString(q.Search) || strings.ContainsRune(q.Search, 0) {
		return false
	}
	return q.Search == "" || q.Operation == organization.ListMembers
}

func memberListStatement(q organization.Query) (string, []any) {
	const selectMembers = `SELECT user_id,role,version::text,authorization_version::text FROM organization.memberships WHERE tenant_id=$1 AND organization_id=$2 AND state='active' AND user_id>$3 COLLATE "C"`
	const order = ` ORDER BY user_id COLLATE "C" LIMIT $4`
	arguments := []any{string(q.TenantID), string(q.OrganizationID), string(q.Cursor), int32(q.Limit + 1)}
	if q.Search == "" {
		return selectMembers + order, arguments
	}
	// Search only the already-visible case-sensitive UserID. strpos treats
	// percent/underscore/backslash literally; no PII/identity attributes are read.
	const search = ` AND strpos(user_id COLLATE "C",$5::text)>0`
	return selectMembers + search + order, append(arguments, q.Search)
}
