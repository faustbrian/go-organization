//go:build integration

package postgres

func ActiveTeamSelectionPlanSQL() map[string]string {
	return map[string]string{
		"scoped":          scopedActiveTeamSelectionSQL,
		"unscoped":        unscopedActiveTeamSelectionSQL,
		"unscoped-before": activeTeamSelectionSQL + ` LIMIT 2`,
	}
}
