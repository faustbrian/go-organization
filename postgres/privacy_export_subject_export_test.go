package postgres

// Test-only access to the actual query/decoder, not a way to mint or replace
// privacy Work. Native infrastructure tests use real driver rows and native
// mutation fixtures; only genuine admission can exercise Stage itself.
var PrivacyExportSubjectCatalogForTest = privacySubjectCatalogSQL

func PrivacyExportSubjectQueryForTest(rows privacySubjectRows) (string, error) {
	catalog, err := readPrivacySubjectCatalog(rows)
	if err != nil {
		return "", err
	}
	return privacySubjectSQL(catalog), nil
}

func PrivacyExportSubjectReadForTest(rows privacySubjectRows, config PrivacyExportSubjectConfig) (uint64, []byte, error) {
	position, records, err := readPrivacySubject(rows, config.MaximumMemberships)
	if err != nil {
		return 0, nil, err
	}
	content, err := encodePrivacySubject(records, config.MaximumBytes)
	if err != nil {
		return 0, nil, err
	}
	return position, content, nil
}
