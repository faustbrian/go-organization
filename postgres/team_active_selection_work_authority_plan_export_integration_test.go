//go:build integration

package postgres

func ActiveTeamSelectionWorkPlanSQL() map[string]string {
	return map[string]string{
		"organization": lockActiveTeamSelectionOrganizationSQL,
		"member":       lockActiveTeamSelectionMemberSQL,
		"team":         lockActiveTeamSelectionTeamSQL,
		"team-member":  lockActiveTeamSelectionTeamMemberSQL,
	}
}
