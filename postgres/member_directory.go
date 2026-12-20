package postgres

import (
	"context"

	organization "github.com/faustbrian/go-organization"
)

var _ organization.MemberDirectoryReader = (*Repository)(nil)

// ReadMemberDirectory selects only unfiltered member.list metadata. The
// original primary owner remains the source of membership and generation.
func (r *Repository) ReadMemberDirectory(ctx context.Context, q organization.MemberDirectoryQuery) (organization.View, error) {
	if ctx == nil || r == nil || r.pool == nil || q.Limit < 1 || q.Limit > 200 || !scope(string(q.TenantID)) || !scope(string(q.ActorID)) || !scope(string(q.OrganizationID)) || q.After != "" && !scope(string(q.After)) {
		return organization.View{}, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	metadata := organization.Query{Operation: organization.Get, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID}
	before, err := r.Read(bounded, metadata)
	if err != nil {
		return organization.View{}, err
	}
	view, err := r.readMemberPage(bounded, organization.Query{Operation: organization.ListMembers, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, Cursor: q.After, Limit: q.Limit}, before)
	if err != nil {
		return organization.View{}, err
	}
	// The page is not a lease. Retain the original primary metadata owner and
	// reject a generation change across row loading, without changing raw reads.
	fence, err := r.Read(bounded, metadata)
	if err != nil {
		return organization.View{}, err
	}
	if fence.Organization != before.Organization || fence.Actor != before.Actor {
		return organization.View{}, organization.ErrForbidden
	}
	if err := bounded.Err(); err != nil {
		return organization.View{}, err
	}
	return view, nil
}

// ListMemberDirectory selects the scoped200 unfiltered page without changing
// the original raw100 or searched200 read paths.
func (s *Service) ListMemberDirectory(ctx context.Context, r organization.MemberDirectoryRequest) (organization.MemberDirectoryPage, error) {
	if s == nil || s.core == nil {
		return organization.MemberDirectoryPage{}, organization.ErrInvalidInput
	}
	return s.core.ListMemberDirectory(ctx, r)
}

// ListMemberDirectory delegates a current read without preparing/replaying a command.
func (s *OperationService) ListMemberDirectory(ctx context.Context, r organization.MemberDirectoryRequest) (organization.MemberDirectoryPage, error) {
	if s == nil || s.state == nil {
		return organization.MemberDirectoryPage{}, organization.ErrInvalidInput
	}
	return s.state().source.ListMemberDirectory(ctx, r)
}

// readMemberPage is the original SQL-builder/scan block. Legacy callers retain
// their existing bounds before entering; the selected reader fixes empty Search.
func (r *Repository) readMemberPage(ctx context.Context, q organization.Query, v organization.View) (organization.View, error) {
	statement, arguments := memberListStatement(q)
	rows, err := r.pool.Raw().Query(ctx, statement, arguments...)
	if err != nil {
		return organization.View{}, storageError(ctx, err)
	}
	defer rows.Close()
	var member, authority string
	for rows.Next() {
		m := organization.Member{OrganizationID: q.OrganizationID, TenantID: q.TenantID, Active: true}
		if err = rows.Scan(&m.UserID, &m.Role, &member, &authority); err != nil {
			return organization.View{}, storageError(ctx, err)
		}
		if m.Version, err = positive(member); err != nil {
			return organization.View{}, err
		}
		if m.AuthorizationVersion, err = positive(authority); err != nil {
			return organization.View{}, err
		}
		if len(v.Members) == int(q.Limit) {
			v.NextCursor = v.Members[len(v.Members)-1].UserID
			break
		}
		v.Members = append(v.Members, m)
	}
	if err = rows.Err(); err != nil {
		return organization.View{}, storageError(ctx, err)
	}
	return v, nil
}
