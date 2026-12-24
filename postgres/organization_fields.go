package postgres

import (
	"context"
	"encoding/hex"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// CommandInput.Descriptor owns this closed selected root schema identity.
const organizationFieldsCommandSchema = "organization-fields"

func organizationFieldsDescriptor(op organization.Operation) identity.FeatureOperation {
	if op != organization.Create && op != organization.Update {
		return identity.FeatureOperation{}
	}
	d := op.Descriptor()
	d.SchemaID = organizationFieldsCommandSchema
	return d
}

func (p *Contributor) organizationCommandDescriptor(b identity.CommandBinding) identity.FeatureOperation {
	op := organization.Operation(b.OperationID)
	if b.SchemaID == memberRolesCommandSchema {
		if p == nil || !p.memberRoles {
			return identity.FeatureOperation{}
		}
		return memberRolesDescriptor(op)
	}
	if b.SchemaID == organization.OrganizationHoldOperation().SchemaID {
		if p == nil || p.organizationHold == nil || op != organization.Update {
			return identity.FeatureOperation{}
		}
		return organization.OrganizationHoldOperation()
	}
	if b.SchemaID == organization.DeletionWaiverOperation().SchemaID {
		if p == nil || p.deletionWaiver == nil || op != organization.Update {
			return identity.FeatureOperation{}
		}
		return organization.DeletionWaiverOperation()
	}
	if b.SchemaID == teamFieldsCommandSchema {
		if p == nil || p.teamFields == (organization.TeamFieldsProfile{}) {
			return identity.FeatureOperation{}
		}
		return teamFieldsDescriptor(op)
	}
	if b.SchemaID == organizationFieldsCommandSchema {
		if p == nil || p.organizationFields == (organization.OrganizationFieldsProfile{}) {
			return identity.FeatureOperation{}
		}
		return organizationFieldsDescriptor(op)
	}
	return op.Descriptor()
}

// decodeOrganizationFields checks every selected name and scalar against the
// configured schema and its exact fingerprint. No serialized extension blob or
// normalization/authorization callback runs inside protected native work.
func (p *Contributor) decodeOrganizationFields(values map[string]identity.FeatureValue) (organization.OrganizationFieldsInput, error) {
	bad := func() (organization.OrganizationFieldsInput, error) {
		return organization.OrganizationFieldsInput{}, organization.ErrInvalidInput
	}
	if p == nil || p.config.OrganizationFields == nil || p.organizationFields == (organization.OrganizationFieldsProfile{}) {
		return bad()
	}
	profile := p.organizationFields
	id, version, fingerprint, count := values["organization.fields.schema-id"], values["organization.fields.schema-version"], values["organization.fields.fingerprint"], values["organization.fields.count"]
	if id.Kind != identity.FeatureText || id.Text != profile.SchemaID || version.Kind != identity.FeatureUint64 || version.Uint64 != uint64(profile.SchemaVersion) || fingerprint.Kind != identity.FeatureText || fingerprint.Text != hex.EncodeToString(profile.Fingerprint[:]) || count.Kind != identity.FeatureUint64 || count.Uint64 > 16 {
		return bad()
	}
	out := organization.OrganizationFieldsInput{Profile: profile}
	previous := -1
	for i := 0; i < int(count.Uint64); i++ {
		prefix := "organization.fields.f" + strconv.Itoa(i)
		name, value := values[prefix+"-name"], values[prefix+"-value"]
		if name.Kind != identity.FeatureText {
			return bad()
		}
		ordinal := -1
		var kind identity.AttributeKind
		for n, field := range p.config.OrganizationFields.Schema.Fields {
			if name.Text == field.Name {
				ordinal, kind = n, field.Kind
				break
			}
		}
		if ordinal <= previous {
			return bad()
		}
		previous = ordinal
		update := identity.AttributeUpdate{Name: name.Text, Value: identity.AttributeValue{Kind: kind, Scalar: identity.AttributeScalar{Kind: kind}}}
		switch kind {
		case identity.AttributeString:
			if value.Kind != identity.FeatureText {
				return bad()
			}
			update.Value.Scalar.String = value.Text
		case identity.AttributeBool:
			if value.Kind != identity.FeatureBool {
				return bad()
			}
			update.Value.Scalar.Bool = value.Bool
		case identity.AttributeInt64:
			if value.Kind != identity.FeatureInt64 {
				return bad()
			}
			update.Value.Scalar.Int64 = value.Int64
		case identity.AttributeTime, identity.AttributeStringList:
			return bad()
		default:
			return bad()
		}
		out.Values = append(out.Values, update)
	}
	expected, err := out.FeatureFields()
	if err != nil {
		return bad()
	}
	selected := 0
	for name := range values {
		if strings.HasPrefix(name, "organization.fields.") {
			selected++
		}
	}
	if selected != len(expected) {
		return bad()
	}
	for _, field := range expected {
		value := values[field.Name]
		if value.Kind != field.Value.Kind || value.Text != field.Value.Text || value.Uint64 != field.Value.Uint64 || value.Int64 != field.Value.Int64 || value.Bool != field.Value.Bool || value.Time != field.Value.Time || value.Bytes != nil {
			return bad()
		}
	}
	return out, nil
}

// PrepareCreateFields selects the existing native create command, risk,
// coordinator and audit owners with exact typed scalar intent.
func (s *Service) PrepareCreateFields(ctx context.Context, r organization.OrganizationFieldsCreateRequest, network string) (PreparedCommand, error) {
	if s == nil || s.organizationFields == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, err := s.organizationFields.PrepareCreate(ctx, r)
	if err != nil {
		return PreparedCommand{}, err
	}
	return s.prepare(ctx, c, network)
}

// PrepareUpdateFields preserves omitted fields and permits actual field-only
// changes. Native execution repeats the merge/no-op/version check on the Work.
func (s *Service) PrepareUpdateFields(ctx context.Context, r organization.OrganizationFieldsUpdateRequest, network string) (PreparedCommand, error) {
	if s == nil || s.organizationFields == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, err := s.organizationFields.PrepareUpdate(ctx, r)
	if err != nil {
		return PreparedCommand{}, err
	}
	return s.prepare(ctx, c, network)
}

// GetOrganizationFields exposes the current root typed projection. Legacy Get
// remains unchanged and never silently acquires this optional table dependency.
func (s *Service) GetOrganizationFields(ctx context.Context, r organization.ReadRequest) (organization.OrganizationFieldsView, error) {
	if s == nil || s.organizationFields == nil {
		return organization.OrganizationFieldsView{}, organization.ErrInvalidInput
	}
	return s.organizationFields.Get(ctx, r)
}
