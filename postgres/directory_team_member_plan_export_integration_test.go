//go:build integration

package postgres

const (
	DirectoryTeamMemberInventoryPlanSQL = directoryTeamMemberInventorySQL
	DirectoryTeamMemberUpsertPlanSQL    = upsertDirectoryTeamMemberSQL
	DirectoryTeamMemberRowPlanSQL       = directoryTeamMemberRowSQL
)
