//go:build integration

package postgres

import identity "github.com/faustbrian/go-identity"

// Test-only access to the selected statement; it cannot mint Work, establish
// companion admission or exercise Stage. Keep those claims in the public test.
func PrivacyExportSubjectDirectoryCompanionQueryForTest(rows privacySubjectRows) (string, error) {
	catalog, err := readPrivacySubjectCatalog(rows)
	if err != nil {
		return "", err
	}
	if !catalog.directory {
		return "", identity.UnavailableError{}
	}
	return privacySubjectSQLWithDirectoryCompanion(catalog), nil
}
