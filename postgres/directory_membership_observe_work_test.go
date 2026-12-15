package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

func scimMembershipObservationScope() (identity.CommandBinding, kernel.FeatureRegistration, identity.FeatureCommandSpec, DirectoryMembershipSource) {
	r := kernel.SCIMManagedReconcileDryRunRegistration()
	b := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAABA", TenantID: "tenant", UserID: "owner", ActorID: "owner", ActorKind: authorization.SubjectUser,
		OperationID: r.Operation.OperationID, SchemaID: r.Operation.SchemaID, SchemaVersion: 1, PolicyID: "scim", PolicyVersion: 1, CorrelationID: "reconcile", RecordID: "connection"}
	s := DirectoryMembershipSource{TenantID: b.TenantID, OrganizationID: "organization", UserID: "member", ProviderID: "provider", ConnectionID: "connection", ResourceID: "resource"}
	f := identity.FeatureCommandSpec{Binding: b, Operation: r.Operation, Fields: []identity.FeatureField{
		{Name: "organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.OrganizationID)}},
		{Name: "provider", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.ProviderID)}},
		{Name: "connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.ConnectionID)}},
	}}
	return b, r, f, s
}

// Invocation custody and PostgreSQL lock behavior belong to the native
// same-Work consumer test; these cases exercise only selector validation.
func TestSCIMMembershipObservationScopeRejectsForeignSourceAndProfile(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan, *identity.FeatureCommandSpec, *DirectoryMembershipSource)
	}{
		{"exact source", func(*identity.CommandBinding, *kernel.FeatureRegistration, *kernel.LifecyclePlan, *identity.FeatureCommandSpec, *DirectoryMembershipSource) {
		}},
		{"tenant", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryMembershipSource) {
			s.TenantID = "other"
		}},
		{"organization", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryMembershipSource) {
			s.OrganizationID = "Organization"
		}},
		{"provider", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryMembershipSource) {
			s.ProviderID = "Provider"
		}},
		{"connection", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, s *DirectoryMembershipSource) {
			s.ConnectionID = "Connection"
		}},
		{"record", func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			b.RecordID = "other"
			f.Binding = *b
		}},
		{"service actor", func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			b.ActorKind = authorization.SubjectServiceAccount
			f.Binding = *b
		}},
		{"different actor", func(b *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			b.ActorID = "other"
			f.Binding = *b
		}},
		{"binding", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			f.Binding.TenantID = "other"
		}},
		{"descriptor", func(_ *identity.CommandBinding, r *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			r.Contributor.ContractID = "other"
		}},
		{"operation", func(_ *identity.CommandBinding, r *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			r.Operation.SchemaID = "other"
		}},
		{"command operation", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			f.Operation.Owner = "other"
		}},
		{"lifecycle", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, l *kernel.LifecyclePlan, _ *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			l.AfterVersion = 1
		}},
		{"missing selector", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			f.Fields = f.Fields[:2]
		}},
		{"duplicate selector", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			f.Fields = append(f.Fields, f.Fields[0])
		}},
		{"selector kind", func(_ *identity.CommandBinding, _ *kernel.FeatureRegistration, _ *kernel.LifecyclePlan, f *identity.FeatureCommandSpec, _ *DirectoryMembershipSource) {
			f.Fields[0].Value.Kind = identity.FeatureBytes
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, r, f, s := scimMembershipObservationScope()
			var lifecycle kernel.LifecyclePlan
			tc.edit(&b, &r, &lifecycle, &f, &s)
			err := requireSCIMMembershipObservationScope(b, r, lifecycle, f, s)
			if tc.name == "exact source" {
				if err != nil {
					t.Fatal("exact native source denied", err)
				}
			} else if err == nil {
				t.Fatal("foreign source or profile admitted")
			}
		})
	}
}

func TestSCIMMembershipObservationReturnsNoProjectionWithoutRepositoryOrWork(t *testing.T) {
	_, _, _, source := scimMembershipObservationScope()
	for _, repository := range []*Repository{nil, {}} {
		for _, ctx := range []context.Context{nil, t.Context()} {
			got, err := repository.ObserveSCIMManagedReconcileDirectoryMembershipAttribution(ctx, kernel.Work{}, nil, identity.Command{}, source)
			if !errors.Is(err, organization.ErrInvalidInput) || got != (DirectoryMembershipAttribution{}) {
				t.Fatal("invalid invocation returned attribution", got, err)
			}
		}
	}
}

func TestSCIMMembershipObservationRetainsAttributionSemantics(t *testing.T) {
	_, _, _, source := scimMembershipObservationScope()
	member := organization.Member{TenantID: source.TenantID, OrganizationID: source.OrganizationID, UserID: source.UserID,
		Role: organization.RoleMember, Version: 7, AuthorizationVersion: 11, Active: true}
	for _, tc := range []struct {
		name string
		edit func(*directoryMembershipAttributionRow)
		want DirectoryMembershipAttribution
	}{
		{"local", func(*directoryMembershipAttributionRow) {}, DirectoryMembershipAttribution{Membership: DirectoryMembershipObservation{Member: member}, OrganizationVersion: 23, CredentialVersion: 2, Local: true}},
		{"selected source", func(r *directoryMembershipAttributionRow) {
			r.contributionVersion = "3"
			r.contributionActive = true
		}, DirectoryMembershipAttribution{Membership: DirectoryMembershipObservation{Member: member, ContributionVersion: 3, ContributionActive: true}, OrganizationVersion: 23, CredentialVersion: 2}},
		{"other source", func(r *directoryMembershipAttributionRow) { r.otherSource = true }, DirectoryMembershipAttribution{Membership: DirectoryMembershipObservation{Member: member}, OrganizationVersion: 23, CredentialVersion: 2, OtherSource: true}},
		{"tombstone", func(r *directoryMembershipAttributionRow) { r.contributionVersion = "3" }, DirectoryMembershipAttribution{Membership: DirectoryMembershipObservation{Member: member, ContributionVersion: 3}, OrganizationVersion: 23, CredentialVersion: 2, Local: true}},
		{"absent member", func(r *directoryMembershipAttributionRow) {
			r.role = ""
			r.memberVersion = "0"
			r.memberEpoch = "0"
			r.memberActive = false
		}, DirectoryMembershipAttribution{OrganizationVersion: 23, CredentialVersion: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := directoryMembershipAttributionRow{role: "member", memberVersion: "7", memberEpoch: "11", memberActive: true,
				resource: string(source.ResourceID), contributionVersion: "0", ownerVersion: "23", credentialVersion: "2"}
			tc.edit(&row)
			got, err := row.attribution(source)
			if err != nil || got != tc.want {
				t.Fatalf("attribution = %#v, %v; want %#v", got, err, tc.want)
			}
		})
	}
}

func TestSCIMMembershipObservationDecodeFailuresReturnZero(t *testing.T) {
	_, _, _, source := scimMembershipObservationScope()
	for _, tc := range []struct {
		name string
		edit func(*directoryMembershipAttributionRow)
	}{
		{"rebound resource", func(r *directoryMembershipAttributionRow) { r.resource = "Resource" }},
		{"owner version", func(r *directoryMembershipAttributionRow) { r.ownerVersion = "0" }},
		{"credential version", func(r *directoryMembershipAttributionRow) { r.credentialVersion = "invalid" }},
		{"member version", func(r *directoryMembershipAttributionRow) { r.memberVersion = "-1" }},
		{"member epoch", func(r *directoryMembershipAttributionRow) { r.memberEpoch = "0" }},
		{"role", func(r *directoryMembershipAttributionRow) { r.role = "unknown" }},
		{"contribution version", func(r *directoryMembershipAttributionRow) { r.contributionVersion = "-1" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := directoryMembershipAttributionRow{role: "member", memberVersion: "7", memberEpoch: "11", memberActive: true,
				resource: string(source.ResourceID), contributionVersion: "3", contributionActive: true, ownerVersion: "23", credentialVersion: "2"}
			tc.edit(&row)
			got, err := row.attribution(source)
			if err == nil || got != (DirectoryMembershipAttribution{}) {
				t.Fatalf("failed attribution = %#v, %v; want zero projection and failure", got, err)
			}
			if tc.name == "rebound resource" && !errors.Is(err, organization.ErrConflict) {
				t.Fatal("resource rebound did not retain conflict semantics", err)
			}
		})
	}
}
