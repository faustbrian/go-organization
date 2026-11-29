package postgres

// SSOProviderRoleRetirementTestSQL exposes the actual statements only to the
// external native-fixture tests. No runtime inspection API is introduced.
var SSOProviderRoleRetirementTestSQL = map[string]string{
	"source":     lockSSOProviderRoleRetirementSourceSQL,
	"create":     createSSOProviderRoleRetirementCheckpointSQL,
	"checkpoint": lockSSOProviderRoleRetirementCheckpointSQL,
	"page":       selectSSOProviderRoleRetirementPageSQL,
	"retire":     retireSSOProviderRoleLinksSQL,
	"advance":    advanceSSOProviderRoleRetirementCheckpointSQL,
}
