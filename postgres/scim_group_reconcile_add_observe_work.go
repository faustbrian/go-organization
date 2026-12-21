package postgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Only the separately selected Group-add preparation may borrow this source
// observation in Apply and its final check. The ordinary User observer remains
// dry-run-only. The SCIM owner retains the exact Team from its original mapping;
// the command additionally fixes the Group and local User before any read.
func requireSCIMGroupAddObservationScope(binding identity.CommandBinding, registration kernel.FeatureRegistration, lifecycle kernel.LifecyclePlan, spec identity.FeatureCommandSpec, source DirectoryTeamGrantScope) error {
	expected := kernel.SCIMManagedReconcileGroupAddRegistration()
	if !source.validate() || registration != expected || lifecycle != (kernel.LifecyclePlan{}) || spec.Operation != expected.Operation || spec.Binding != binding ||
		binding.ValidateFor(expected.Operation) != nil || binding.TenantID != source.TenantID || binding.RecordID != string(source.ConnectionID) ||
		binding.ActorKind != authorization.SubjectUser || binding.UserID == "" || binding.ActorID != identity.ActorID(binding.UserID) {
		return identity.ForbiddenError{}
	}
	for _, selector := range []struct{ name, value string }{
		{"organization", string(source.OrganizationID)}, {"provider", string(source.ProviderID)}, {"connection", string(source.ConnectionID)},
		{"child-resource", string(source.GroupID)}, {"child-user", string(source.UserID)},
	} {
		found := false
		for _, field := range spec.Fields {
			if field.Name != selector.name {
				continue
			}
			if found || field.Value.Kind != identity.FeatureText || field.Value.Text != selector.value {
				return identity.ForbiddenError{}
			}
			found = true
		}
		if !found {
			return identity.ForbiddenError{}
		}
	}
	return nil
}
