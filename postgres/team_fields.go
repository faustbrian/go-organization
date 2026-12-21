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
const teamFieldsCommandSchema = "organization-team-fields"

func teamFieldsDescriptor(op organization.Operation) identity.FeatureOperation {
	if op != organization.CreateTeam && op != organization.UpdateTeam {
		return identity.FeatureOperation{}
	}
	d := op.Descriptor()
	d.SchemaID = teamFieldsCommandSchema
	return d
}

// decodeTeamFields checks every selected name and scalar against the
// configured schema and its exact fingerprint. No serialized extension blob or
// normalization/authorization callback runs inside protected native work.
func (p *Contributor) decodeTeamFields(values map[string]identity.FeatureValue) (organization.TeamFieldsInput, error) {
	bad := func() (organization.TeamFieldsInput, error) {
		return organization.TeamFieldsInput{}, organization.ErrInvalidInput
	}
	if p == nil || p.config.TeamFields == nil || p.teamFields == (organization.TeamFieldsProfile{}) {
		return bad()
	}
	profile := p.teamFields
	id, version, fingerprint, count := values["team.fields.schema-id"], values["team.fields.schema-version"], values["team.fields.fingerprint"], values["team.fields.count"]
	if id.Kind != identity.FeatureText || id.Text != profile.SchemaID || version.Kind != identity.FeatureUint64 || version.Uint64 != uint64(profile.SchemaVersion) || fingerprint.Kind != identity.FeatureText || fingerprint.Text != hex.EncodeToString(profile.Fingerprint[:]) || count.Kind != identity.FeatureUint64 || count.Uint64 > 16 {
		return bad()
	}
	out := organization.TeamFieldsInput{Profile: profile}
	previous := -1
	for i := 0; i < int(count.Uint64); i++ {
		prefix := "team.fields.f" + strconv.Itoa(i)
		name, value := values[prefix+"-name"], values[prefix+"-value"]
		if name.Kind != identity.FeatureText {
			return bad()
		}
		ordinal := -1
		var kind identity.AttributeKind
		for n, field := range p.config.TeamFields.Schema.Fields {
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
		if strings.HasPrefix(name, "team.fields.") {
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

// PrepareCreateTeamFields selects the existing native create command, risk,
// coordinator and audit owners with exact typed scalar intent.
func (s *Service) PrepareCreateTeamFields(ctx context.Context, r organization.TeamFieldsCreateRequest, network string) (PreparedCommand, error) {
	if s == nil || s.teamFields == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, err := s.teamFields.PrepareCreate(ctx, r)
	if err != nil {
		return PreparedCommand{}, err
	}
	return s.prepare(ctx, c, network)
}

// PrepareUpdateTeamFields preserves omitted fields and permits actual field-only
// changes. Native execution repeats the merge/no-op/version check on the Work.
func (s *Service) PrepareUpdateTeamFields(ctx context.Context, r organization.TeamFieldsUpdateRequest, network string) (PreparedCommand, error) {
	if s == nil || s.teamFields == nil {
		return PreparedCommand{}, organization.ErrInvalidInput
	}
	c, err := s.teamFields.PrepareUpdate(ctx, r)
	if err != nil {
		return PreparedCommand{}, err
	}
	return s.prepare(ctx, c, network)
}

// GetTeamFields exposes the current root typed projection. Legacy Get
// remains unchanged and never silently acquires this optional table dependency.
func (s *Service) GetTeamFields(ctx context.Context, r organization.TeamReadRequest) (organization.TeamFieldsView, error) {
	if s == nil || s.teamFields == nil {
		return organization.TeamFieldsView{}, organization.ErrInvalidInput
	}
	return s.teamFields.Get(ctx, r)
}
