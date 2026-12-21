package postgres

import identity "github.com/faustbrian/go-identity"

// Test-only access to the actual query and writer's closed scalar argument
// builder; it adds no production API or alternate statement implementation.
func OrganizationFieldsMeasurementStatements() (string, string, string) {
	return organizationFieldsReadSQL, organizationFieldsProfileInsertSQL, organizationFieldsValueUpsertSQL
}
func OrganizationFieldsMeasurementArguments(tenant, org string, ordinal int16, value identity.AttributeUpdate) ([]any, error) {
	return organizationFieldsValueArguments(tenant, org, ordinal, value)
}
