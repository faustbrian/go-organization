package postgres

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

var _ organization.OrganizationFieldsReader = (*Repository)(nil)

// Exact tenant/org primary-key lookup; the installed ordinal uniqueness and
// CHECK1..16 bound each profile to16 scalars. LIMIT17 detects malformed excess.
// Work accepts a leading SQL verb and a closed primitive scan vocabulary.
// Explicit presence flags preserve null-vs-false/zero without **bool/**int16
// scanners, which the same native Work deliberately does not admit.
const organizationFieldsReadSQL = `SELECT /* organization.fields.read */
p.schema_id,p.schema_version,p.fingerprint,v.ordinal IS NOT NULL,COALESCE(v.ordinal,0)::bigint,
COALESCE(v.field_name,''),COALESCE(v.kind,''),COALESCE(v.text_value,''),COALESCE(v.int_value,0),COALESCE(v.bool_value,false),
v.text_value IS NOT NULL,v.int_value IS NOT NULL,v.bool_value IS NOT NULL
FROM organization.field_profiles p LEFT JOIN organization.field_values v USING(tenant_id,organization_id)
WHERE p.tenant_id=$1 AND p.organization_id=$2 ORDER BY v.ordinal LIMIT 17`

type organizationFieldRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

func scanOrganizationFields(rows organizationFieldRows) (organization.OrganizationFieldsInput, error) {
	if rows == nil {
		return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
	}
	defer rows.Close()
	out := organization.OrganizationFieldsInput{}
	previous := int64(0)
	for rows.Next() {
		var id string
		var version uint32
		var fingerprint []byte
		var ordinal, integer int64
		var name, kind, text string
		var present, boolean, textPresent, intPresent, boolPresent bool
		if err := rows.Scan(&id, &version, &fingerprint, &present, &ordinal, &name, &kind, &text, &integer, &boolean, &textPresent, &intPresent, &boolPresent); err != nil {
			return organization.OrganizationFieldsInput{}, err
		}
		profile := organization.OrganizationFieldsProfile{SchemaID: id, SchemaVersion: version}
		if len(fingerprint) != 32 {
			return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
		}
		copy(profile.Fingerprint[:], fingerprint)
		if out.Profile != (organization.OrganizationFieldsProfile{}) && out.Profile != profile {
			return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
		}
		out.Profile = profile
		if !present {
			if ordinal != 0 || name != "" || kind != "" || text != "" || integer != 0 || boolean || textPresent || intPresent || boolPresent || len(out.Values) != 0 {
				return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
			}
			continue
		}
		if ordinal <= previous || ordinal > 16 || name == "" || kind == "" {
			return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
		}
		previous = ordinal
		value := identity.AttributeValue{Kind: identity.AttributeKind(kind), Scalar: identity.AttributeScalar{Kind: identity.AttributeKind(kind)}}
		switch value.Kind {
		case identity.AttributeString:
			if !textPresent || intPresent || boolPresent {
				return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
			}
			value.Scalar.String = text
		case identity.AttributeInt64:
			if textPresent || !intPresent || boolPresent {
				return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
			}
			value.Scalar.Int64 = integer
		case identity.AttributeBool:
			if textPresent || intPresent || !boolPresent {
				return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
			}
			value.Scalar.Bool = boolean
		case identity.AttributeTime, identity.AttributeStringList:
			return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
		default:
			return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
		}
		out.Values = append(out.Values, identity.AttributeUpdate{Name: name, Value: value})
	}
	if err := rows.Err(); err != nil {
		return organization.OrganizationFieldsInput{}, err
	}
	if _, err := out.FeatureFields(); err != nil {
		return organization.OrganizationFieldsInput{}, organization.ErrUnavailable
	}
	return out, nil
}

// ReadOrganizationFields reuses current primary metadata and fences it across
// owned row loading. It never authenticates ActorID or calls external policy.
func (r *Repository) ReadOrganizationFields(ctx context.Context, q organization.OrganizationFieldsQuery) (organization.OrganizationFieldsSnapshot, error) {
	if r == nil || r.pool == nil || ctx == nil || q.Operation != organization.Get && q.Operation != organization.Update || !scope(string(q.TenantID)) || !scope(string(q.ActorID)) || !scope(string(q.OrganizationID)) {
		return organization.OrganizationFieldsSnapshot{}, organization.ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	query := organization.Query{Operation: organization.Get, TenantID: q.TenantID, ActorID: q.ActorID, OrganizationID: q.OrganizationID}
	before, err := r.Read(bounded, query)
	if err != nil {
		return organization.OrganizationFieldsSnapshot{}, err
	}
	rows, err := r.pool.Raw().Query(bounded, organizationFieldsReadSQL, string(q.TenantID), string(q.OrganizationID))
	if err != nil {
		return organization.OrganizationFieldsSnapshot{}, storageError(bounded, err)
	}
	// The scanner closes before the generation reread; pgx Rows.Close also
	// permits this unconditional caller-owned cleanup on every return path.
	defer rows.Close()
	fields, err := scanOrganizationFields(rows)
	if err != nil {
		return organization.OrganizationFieldsSnapshot{}, storageError(bounded, err)
	}
	fresh, err := r.Read(bounded, query)
	if err != nil {
		return organization.OrganizationFieldsSnapshot{}, err
	}
	if fresh.Organization != before.Organization || fresh.Actor != before.Actor {
		return organization.OrganizationFieldsSnapshot{}, organization.ErrForbidden
	}
	if err := bounded.Err(); err != nil {
		return organization.OrganizationFieldsSnapshot{}, err
	}
	return organization.OrganizationFieldsSnapshot{Organization: fresh.Organization, Actor: fresh.Actor, Profile: fields.Profile, Values: fields.Values}, nil
}

func (p *Contributor) currentOrganizationFields(ctx context.Context, w kernel.Work, c nativeCommand) (organization.OrganizationFieldsInput, error) {
	rows, err := w.Query(ctx, organizationFieldsReadSQL, string(c.spec.Binding.TenantID), string(c.org.ID))
	if err != nil {
		return organization.OrganizationFieldsInput{}, err
	}
	current, err := scanOrganizationFields(rows)
	if err != nil {
		return organization.OrganizationFieldsInput{}, err
	}
	if current.Profile != (organization.OrganizationFieldsProfile{}) && current.Profile != p.organizationFields {
		return organization.OrganizationFieldsInput{}, identity.ConflictError{}
	}
	return current, nil
}

func (p *Contributor) mergedOrganizationFields(current, updates organization.OrganizationFieldsInput) (organization.OrganizationFieldsInput, bool, error) {
	merged := organization.OrganizationFieldsInput{Profile: p.organizationFields, Values: slices.Clone(current.Values)}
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
	for _, field := range p.config.OrganizationFields.Schema.Fields {
		for _, value := range merged.Values {
			if value.Name == field.Name && value.Value.Kind == field.Kind {
				ordered = append(ordered, value)
			}
		}
	}
	if len(ordered) != len(merged.Values) {
		return organization.OrganizationFieldsInput{}, false, identity.ConflictError{}
	}
	merged.Values = ordered
	if _, err := merged.FeatureFields(); err != nil {
		return organization.OrganizationFieldsInput{}, false, identity.ConflictError{}
	}
	return merged, changed, nil
}

func (p *Contributor) organizationFieldsChanged(ctx context.Context, w kernel.Work, c nativeCommand) (bool, error) {
	current, err := p.currentOrganizationFields(ctx, w, c)
	if err != nil {
		return false, err
	}
	_, changed, err := p.mergedOrganizationFields(current, c.organizationFields)
	return changed, err
}

const organizationFieldsProfileInsertSQL = `INSERT INTO organization.field_profiles(tenant_id,organization_id,schema_id,schema_version,fingerprint) VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant_id,organization_id) DO NOTHING`
const organizationFieldsValueUpsertSQL = `INSERT INTO organization.field_values(tenant_id,organization_id,ordinal,field_name,kind,text_value,int_value,bool_value) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(tenant_id,organization_id,field_name) DO UPDATE SET ordinal=EXCLUDED.ordinal,kind=EXCLUDED.kind,text_value=EXCLUDED.text_value,int_value=EXCLUDED.int_value,bool_value=EXCLUDED.bool_value`

func organizationFieldsValueArguments(tenant, org string, ordinal int16, value identity.AttributeUpdate) ([]any, error) {
	if ordinal < 1 || ordinal > 16 {
		return nil, identity.ConflictError{}
	}
	var text, integer, boolean any
	switch value.Value.Kind {
	case identity.AttributeString:
		text = value.Value.Scalar.String
	case identity.AttributeInt64:
		integer = value.Value.Scalar.Int64
	case identity.AttributeBool:
		boolean = value.Value.Scalar.Bool
	case identity.AttributeTime, identity.AttributeStringList:
		return nil, identity.ConflictError{}
	default:
		return nil, identity.ConflictError{}
	}
	return []any{tenant, org, ordinal, value.Name, string(value.Value.Kind), text, integer, boolean}, nil
}

// The existing create/update has already locked and fenced the aggregate.
// Header, scalars, aggregate successor, journal, audit and lifecycle effects all
// commit on this same Work; no callback, private transaction or retry is added.
func (p *Contributor) writeOrganizationFields(ctx context.Context, w kernel.Work, c nativeCommand) error {
	current, err := p.currentOrganizationFields(ctx, w, c)
	if err != nil {
		return err
	}
	if _, _, err := p.mergedOrganizationFields(current, c.organizationFields); err != nil {
		return err
	}
	profile := p.organizationFields
	if _, err := w.Exec(ctx, organizationFieldsProfileInsertSQL, string(c.spec.Binding.TenantID), string(c.org.ID), profile.SchemaID, int64(profile.SchemaVersion), profile.Fingerprint[:]); err != nil {
		return err
	}
	for _, value := range c.organizationFields.Values {
		ordinal := int16(0)
		for i, field := range p.config.OrganizationFields.Schema.Fields {
			if field.Name == value.Name {
				ordinal = int16(i + 1)
				break
			}
		}
		arguments, err := organizationFieldsValueArguments(string(c.spec.Binding.TenantID), string(c.org.ID), ordinal, value)
		if err != nil {
			return err
		}
		if _, err := w.Exec(ctx, organizationFieldsValueUpsertSQL, arguments...); err != nil {
			return err
		}
	}
	return nil
}
