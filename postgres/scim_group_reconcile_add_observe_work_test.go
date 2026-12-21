package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func scimGroupAddObservationScope() (identity.CommandBinding, kernel.FeatureRegistration, identity.FeatureCommandSpec, DirectoryTeamGrantScope) {
	b, _, spec, original := scimMembershipObservationScope()
	registration := kernel.SCIMManagedReconcileGroupAddRegistration()
	b.OperationID, b.SchemaID = registration.Operation.OperationID, registration.Operation.SchemaID
	spec.Binding, spec.Operation = b, registration.Operation
	source := DirectoryTeamGrantScope{TenantID: original.TenantID, OrganizationID: original.OrganizationID, ProviderID: original.ProviderID,
		ConnectionID: original.ConnectionID, GroupID: "group", TeamID: "team", UserID: "member"}
	spec.Fields = append(spec.Fields,
		identity.FeatureField{Name: "child-resource", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(source.GroupID)}},
		identity.FeatureField{Name: "child-user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(source.UserID)}})
	return b, registration, spec, source
}

func TestSCIMGroupAddObservationRequiresExactSelectedOriginal(t *testing.T) {
	b, registration, spec, source := scimGroupAddObservationScope()
	if err := requireSCIMGroupMembershipObservationScope(b, registration, kernel.LifecyclePlan{}, spec, source); err != nil {
		t.Fatal("selected Group add cannot observe its original source", err)
	}
	if err := requireSCIMMembershipObservationScope(b, registration, kernel.LifecyclePlan{}, spec, DirectoryMembershipSource{
		TenantID: source.TenantID, OrganizationID: source.OrganizationID, ProviderID: source.ProviderID, ConnectionID: source.ConnectionID,
		ResourceID: source.GroupID, UserID: source.UserID}); err == nil {
		t.Fatal("Group selection broadened the ordinary User observer")
	}
	for _, edit := range []func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan, *identity.FeatureCommandSpec, *DirectoryTeamGrantScope){
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryTeamGrantScope) {
			s.TenantID = "other"
		},
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryTeamGrantScope) {
			s.OrganizationID = "other"
		},
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryTeamGrantScope) {
			s.ProviderID = "other"
		},
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryTeamGrantScope) {
			s.ConnectionID = "other"
		},
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryTeamGrantScope) {
			s.GroupID = "other"
		},
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryTeamGrantScope) {
			s.UserID = "other"
		},
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryTeamGrantScope) {
			s.TeamID = ""
		},
		func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryTeamGrantScope) {
			b.ActorKind = authorization.SubjectServiceAccount
			f.Binding = *b
		},
		func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryTeamGrantScope) {
			b.ActorID = "foreign"
			f.Binding = *b
		},
		func(_ *identity.CommandBinding, r *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, _ *DirectoryTeamGrantScope) {
			*r = kernel.SCIMManagedReconcileApplyRegistration()
		},
		func(_ *identity.CommandBinding, r *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, _ *DirectoryTeamGrantScope) {
			r.Contributor.Version++
		},
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, _ *DirectoryTeamGrantScope) {
			l.AfterVersion = 1
		},
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryTeamGrantScope) {
			f.Fields = f.Fields[:4]
		},
		func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryTeamGrantScope) {
			f.Fields = append(f.Fields, f.Fields[4])
		},
	} {
		b, r, f, s := scimGroupAddObservationScope()
		var lifecycle kernel.LifecyclePlan
		edit(&b, &r, &lifecycle, &f, &s)
		if err := requireSCIMGroupMembershipObservationScope(b, r, lifecycle, f, s); err == nil {
			t.Fatal("foreign Group add source, actor or profile was observed")
		}
	}
}
