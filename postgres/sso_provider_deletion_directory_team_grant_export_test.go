package postgres

// SSOProviderDirectoryTeamGrantRetirementTestSQL exposes actual statements to
// external populated integration measurements, not to production callers.
var SSOProviderDirectoryTeamGrantRetirementTestSQL = map[string]string{
	"source": lockSSOProviderDirectoryTeamRetirementSourceSQL,
	"grant":  lockSSOProviderDirectoryTeamRetirementGrantSQL,
	"retire": retireSSOProviderDirectoryTeamGrantSQL,
}
