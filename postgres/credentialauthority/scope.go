package credentialauthority

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// OrganizationAuthorityScope binds target authorization to one organization,
// not the session/global user namespace. The length-framed, domain-separated
// digest keeps a full canonical 128-byte organization ID inside the owner's
// bounded namespace. It supplies no authority or freshness on its own.
func OrganizationAuthorityScope(tenant identity.TenantID, org organization.ID, user identity.UserID) (authority.AuthorityScope, error) {
	if !scope(string(tenant)) || !scope(string(org)) || !scope(string(user)) {
		return authority.AuthorityScope{}, organization.ErrInvalidInput
	}
	h := sha256.Sum256([]byte("golib.organization.authorization.v1\x00" + strconv.Itoa(len(org)) + ":" + string(org)))
	return authority.AuthorityScope{TenantID: authorization.TenantID(tenant), PolicyNamespace: "organization-v1-" + hex.EncodeToString(h[:]), SubjectID: authorization.SubjectID(user)}, nil
}

func scope(s string) bool {
	return (identity.User{ID: identity.UserID(s), TenantID: "scope", Status: identity.StatusActive, Version: 1}).Validate("scope") == nil
}
