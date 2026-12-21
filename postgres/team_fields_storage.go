package postgres

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

var _ organization.TeamFieldsReader = (*Repository)(nil)

// Exact tenant/org/team primary-key lookup; the installed ordinal uniqueness and
// CHECK1..16 bound each profile to16 scalars. LIMIT17 detects malformed excess.
// Work accepts a leading SQL verb and a closed primitive scan vocabulary.
// Explicit presence flags preserve null-vs-false/zero without **bool/**int16
// scanners, which the same native Work deliberately does not admit.
const teamFieldsReadSQL = `SELECT /* organization.team-fields.read */
p.schema_id,p.schema_version,p.fingerprint,v.ordinal IS NOT NULL,COALESCE(v.ordinal,0)::bigint,
COALESCE(v.field_name,''),COALESCE(v.kind,''),COALESCE(v.text_value,''),COALESCE(v.int_value,0),COALESCE(v.bool_value,false),
v.text_value IS NOT NULL,v.int_value IS NOT NULL,v.bool_value IS NOT NULL
FROM organization.team_field_profiles p LEFT JOIN organization.team_field_values v USING(tenant_id,organization_id,team_id)
WHERE p.tenant_id=$1 AND p.organization_id=$2 AND p.team_id=$3 ORDER BY v.ordinal LIMIT 17`

func scanTeamFields(rows organizationFieldRows) (organization.TeamFieldsInput, error) {
	if rows == nil {
		return organization.TeamFieldsInput{}, organization.ErrUnavailable
	}
	defer rows.Close()
	out := organization.TeamFieldsInput{}
	previous := int64(0)
	for rows.Next() {
		var id string
		var version uint32
		var fingerprint []byte
		var ordinal, integer int64
		var name, kind, text string
		var present, boolean, textPresent, intPresent, boolPresent bool
		if err := rows.Scan(&id, &version, &fingerprint, &present, &ordinal, &name, &kind, &text, &integer, &boolean, &textPresent, &intPresent, &boolPresent); err != nil {
			return organization.TeamFieldsInput{}, err
		}
		profile := organization.TeamFieldsProfile{SchemaID: id, SchemaVersion: version}
		if len(fingerprint) != 32 {
			return organization.TeamFieldsInput{}, organization.ErrUnavailable
		}
		copy(profile.Fingerprint[:], fingerprint)
		if out.Profile != (organization.TeamFieldsProfile{}) && out.Profile != profile {
			return organization.TeamFieldsInput{}, organization.ErrUnavailable
		}
		out.Profile = profile
		if !present {
			if ordinal != 0 || name != "" || kind != "" || text != "" || integer != 0 || boolean || textPresent || intPresent || boolPresent || len(out.Values) != 0 {
				return organization.TeamFieldsInput{}, organization.ErrUnavailable
			}
			continue
		}
		if ordinal <= previous || ordinal > 16 || name == "" || kind == "" {
			return organization.TeamFieldsInput{}, organization.ErrUnavailable
		}
		previous = ordinal
		value := identity.AttributeValue{Kind: identity.AttributeKind(kind), Scalar: identity.AttributeScalar{Kind: identity.AttributeKind(kind)}}
		switch value.Kind {
		case identity.AttributeString:
			if !textPresent || intPresent || boolPresent {
				return organization.TeamFieldsInput{}, organization.ErrUnavailable
			}
			value.Scalar.String = text
		case identity.AttributeInt64:
			if textPresent || !intPresent || boolPresent {
				return organization.TeamFieldsInput{}, organization.ErrUnavailable
			}
			value.Scalar.Int64 = integer
		case identity.AttributeBool:
			if textPresent || intPresent || !boolPresent {
				return organization.TeamFieldsInput{}, organization.ErrUnavailable
			}
			value.Scalar.Bool = boolean
		case identity.AttributeTime, identity.AttributeStringList:
			return organization.TeamFieldsInput{}, organization.ErrUnavailable
		default:
			return organization.TeamFieldsInput{}, organization.ErrUnavailable
		}
		out.Values = append(out.Values, identity.AttributeUpdate{Name: name, Value: value})
	}
	if err := rows.Err(); err != nil {
		return organization.TeamFieldsInput{}, err
	}
	if _, err := out.FeatureFields(); err != nil {
		return organization.TeamFieldsInput{}, organization.ErrUnavailable
	}
	return out, nil
}

// ReadTeamFields reuses current primary team metadata and fences it across
// owned row loading. It never authenticates ActorID or calls external policy.
func (r *Repository) ReadTeamFields(ctx context.Context, q organization.TeamFieldsQuery) (organization.TeamFieldsSnapshot, error) {
	if r == nil || r.pool == nil || ctx == nil || q.Operation != organization.GetTeam && q.Operation != organization.UpdateTeam || !scope(string(q.TenantID)) || !scope(string(q.ActorID)) || !scope(string(q.OrganizationID)) || !scope(string(q.TeamID)) {
		return organization.TeamFieldsSnapshot{}, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	query := organization.Query{Operation: organization.GetTeam, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID, TeamID: q.TeamID}
	before, err := r.Read(bounded, query)
	if err != nil {
		return organization.TeamFieldsSnapshot{}, err
	}
	rows, err := r.pool.Raw().Query(bounded, teamFieldsReadSQL, string(q.TenantID), string(q.OrganizationID), string(q.TeamID))
	if err != nil {
		return organization.TeamFieldsSnapshot{}, storageError(bounded, err)
	}
	// The scanner closes before the generation reread; pgx Rows.Close also
	// permits this unconditional caller-owned cleanup on every return path.
	defer rows.Close()
	fields, err := scanTeamFields(rows)
	if err != nil {
		return organization.TeamFieldsSnapshot{}, storageError(bounded, err)
	}
	fresh, err := r.Read(bounded, query)
	if err != nil {
		return organization.TeamFieldsSnapshot{}, err
	}
	if fresh.Organization != before.Organization || fresh.Actor != before.Actor || fresh.Team != before.Team {
		return organization.TeamFieldsSnapshot{}, organization.ErrForbidden
	}
	if err := bounded.Err(); err != nil {
		return organization.TeamFieldsSnapshot{}, err
	}
	return organization.TeamFieldsSnapshot{Organization: fresh.Organization, Actor: fresh.Actor, Team: fresh.Team, Profile: fields.Profile, Values: fields.Values}, nil
}

func (p *Contributor) currentTeamFields(ctx context.Context, w kernel.Work, c nativeCommand) (organization.TeamFieldsInput, error) {
	rows, err := w.Query(ctx, teamFieldsReadSQL, string(c.spec.Binding.TenantID), string(c.org.ID), string(c.team.ID))
	if err != nil {
		return organization.TeamFieldsInput{}, err
	}
	current, err := scanTeamFields(rows)
	if err != nil {
		return organization.TeamFieldsInput{}, err
	}
	if current.Profile != (organization.TeamFieldsProfile{}) && current.Profile != p.teamFields {
		return organization.TeamFieldsInput{}, identity.ConflictError{}
	}
	return current, nil
}

func (p *Contributor) mergedTeamFields(current, updates organization.TeamFieldsInput) (organization.TeamFieldsInput, bool, error) {
	merged := organization.TeamFieldsInput{Profile: p.teamFields, Values: slices.Clone(current.Values)}
	changed := false
	for _, value := range updates.Values {
		found := false
		for i, old := range merged.Values {
			if value.Name == old.Name {
				found = true
				if value.Value.Kind != old.Value.Kind || value.Value.Scalar != old.Value.Scalar {
					changed = true
				}
				merged.Values[i] = value
				break
			}
		}
		if !found {
			merged.Values = append(merged.Values, value)
			changed = true
		}
	}
	ordered := make([]identity.AttributeUpdate, 0, len(merged.Values))
	for _, field := range p.config.TeamFields.Schema.Fields {
		for _, value := range merged.Values {
			if value.Name == field.Name && value.Value.Kind == field.Kind {
				ordered = append(ordered, value)
			}
		}
	}
	if len(ordered) != len(merged.Values) {
		return organization.TeamFieldsInput{}, false, identity.ConflictError{}
	}
	merged.Values = ordered
	if _, err := merged.FeatureFields(); err != nil {
		return organization.TeamFieldsInput{}, false, identity.ConflictError{}
	}
	return merged, changed, nil
}

func (p *Contributor) teamFieldsChanged(ctx context.Context, w kernel.Work, c nativeCommand) (bool, error) {
	current, err := p.currentTeamFields(ctx, w, c)
	if err != nil {
		return false, err
	}
	_, changed, err := p.mergedTeamFields(current, c.teamFields)
	return changed, err
}

const teamFieldsProfileInsertSQL = `INSERT INTO organization.team_field_profiles(tenant_id,organization_id,team_id,schema_id,schema_version,fingerprint) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(tenant_id,organization_id,team_id) DO NOTHING`
const teamFieldsValueUpsertSQL = `INSERT INTO organization.team_field_values(tenant_id,organization_id,team_id,ordinal,field_name,kind,text_value,int_value,bool_value) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT(tenant_id,organization_id,team_id,field_name) DO UPDATE SET ordinal=EXCLUDED.ordinal,kind=EXCLUDED.kind,text_value=EXCLUDED.text_value,int_value=EXCLUDED.int_value,bool_value=EXCLUDED.bool_value`

func teamFieldsValueArguments(tenant, org, team string, ordinal int16, value identity.AttributeUpdate) ([]any, error) {
	args, err := organizationFieldsValueArguments(tenant, org, ordinal, value)
	if err != nil {
		return nil, err
	}
	return append([]any{tenant, org, team}, args[2:]...), nil
}

// The existing create/update has already locked and fenced the aggregate.
// Header, scalars, aggregate successor, journal, audit and lifecycle effects all
// commit on this same Work; no callback, private transaction or retry is added.
func (p *Contributor) writeTeamFields(ctx context.Context, w kernel.Work, c nativeCommand) error {
	current, err := p.currentTeamFields(ctx, w, c)
	if err != nil {
		return err
	}
	if _, _, err := p.mergedTeamFields(current, c.teamFields); err != nil {
		return err
	}
	profile := p.teamFields
	if _, err := w.Exec(ctx, teamFieldsProfileInsertSQL, string(c.spec.Binding.TenantID), string(c.org.ID), string(c.team.ID), profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]); err != nil {
		return err
	}
	for _, value := range c.teamFields.Values {
		ordinal := int16(0)
		for i, field := range p.config.TeamFields.Schema.Fields {
			if field.Name == value.Name {
				ordinal = int16(i + 1)
				break
			}
		}
		arguments, err := teamFieldsValueArguments(string(c.spec.Binding.TenantID), string(c.org.ID), string(c.team.ID), ordinal, value)
		if err != nil {
			return err
		}
		if _, err := w.Exec(ctx, teamFieldsValueUpsertSQL, arguments...); err != nil {
			return err
		}
	}
	return nil
}
