package postgres

// SSOProviderDirectoryMembershipGrantRetirementTestSQL exposes the actual
// bounded statements only to populated native measurements.
var SSOProviderDirectoryMembershipGrantRetirementTestSQL = map[string]string{
	"source":             lockSSOProviderDirectoryTeamRetirementSourceSQL,
	"survivor-source":    lockProviderDeletionMembershipSurvivorSourceSQL,
	"contribution":       lockProviderDeletionMembershipContributionSQL,
	"retire":             updateDirectoryMembershipGrantSQL,
	"owner":              lockDirectoryMembershipOwnerSQL,
	"final-contribution": requireDirectoryMembershipGrantSQL,
}
