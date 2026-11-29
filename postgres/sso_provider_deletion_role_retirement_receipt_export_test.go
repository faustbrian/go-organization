package postgres

// SSOProviderRoleRetirementReceiptTestSQL exposes the actual statements only
// to external native-fixture tests, not to runtime callers.
var SSOProviderRoleRetirementReceiptTestSQL = map[string]string{
	"insert":   insertSSOProviderRoleRetirementReceiptSQL,
	"receipt":  selectSSOProviderRoleRetirementReceiptSQL,
	"current":  selectSSOProviderRoleRetirementCurrentSQL,
	"recover":  recoverSSOProviderRoleRetirementReceiptSQL,
	"terminal": selectSSOProviderRoleRetirementTerminalReceiptSQL,
}
