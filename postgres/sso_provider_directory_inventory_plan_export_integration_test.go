//go:build integration

package postgres

// SSOProviderDirectoryInventoryPlanSQL exposes the actual query text to the
// representative external-package integration test.
func SSOProviderDirectoryInventoryPlanSQL() map[string]string {
	return map[string]string{
		"source":       selectProviderDirectoryInventorySourceSQL,
		"membership":   selectProviderDirectoryMembershipInventorySQL,
		"team":         selectProviderDirectoryTeamInventorySQL,
		"installation": requireProviderDirectoryInventoryInstallationSQL,
	}
}
