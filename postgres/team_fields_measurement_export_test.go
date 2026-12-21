package postgres

import identity "github.com/faustbrian/go-identity"

// Test-only access measures the executed owner statements and argument builder.
func TeamFieldsMeasurementStatements() (string, string, string) {
	return teamFieldsReadSQL, teamFieldsProfileInsertSQL, teamFieldsValueUpsertSQL
}

func TeamFieldsMeasurementArguments(tenant, org, team string, ordinal int16, value identity.AttributeUpdate) ([]any, error) {
	return teamFieldsValueArguments(tenant, org, team, ordinal, value)
}
