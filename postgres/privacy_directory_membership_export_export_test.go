package postgres

import identity "github.com/faustbrian/go-identity"

// Test-only access to the actual query and decoder. This supplies no privacy
// Work, cut, Stage authority or proof of a genuine SCIM writer cohort.
var PrivacyDirectoryMembershipExportSQLForTest = privacyDirectoryMembershipExportSQL

func PrivacyDirectoryMembershipExportReadForTest(rows privacySubjectRows, tenant identity.TenantID, subject identity.UserID, config PrivacyDirectoryMembershipExportConfig) ([]byte, error) {
	return readPrivacyDirectoryMemberships(rows, tenant, subject, config)
}
