package organization

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// OrganizationFieldsConfig selects only ordinary scalar organization metadata.
// The initial profile admits <=16 string/bool/int64 declarations, <=64-byte names
// and <=8192 canonical name/kind/value bytes. Lists, times, secret/indexed fields
// and self writes are not selected. Schema version owns callback semantics too.
type OrganizationFieldsConfig struct {
	Schema           identity.AttributeSchema
	Normalize        identity.NormalizeAttributeFunc
	Validate         identity.ValidateAttributeFunc
	Redact           identity.RedactFunc
	RedactionReasons []identity.PolicyReason
}

// OrganizationFieldsProfile binds the exact immutable declared schema. It is
// structural metadata, not permission or a storage/authentication capability.
type OrganizationFieldsProfile struct {
	SchemaID      string
	SchemaVersion uint32
	Fingerprint   [32]byte
}

// Profile validates and fingerprints the selected closed schema. This does not
// authorize an actor or validate callbacks. Native composition compares this
// exact descriptor before decoding, persisting or disclosing selected fields.
func (c OrganizationFieldsConfig) Profile() (OrganizationFieldsProfile, error) {
	if c.Schema.Validate() != nil || len(c.Schema.Fields) > 16 {
		return OrganizationFieldsProfile{}, ErrInvalidInput
	}
	defaults := make([]identity.AttributeUpdate, 0, len(c.Schema.Fields))
	for _, field := range c.Schema.Fields {
		if len(field.Name) > 64 || field.Name == "name" || field.Name == "slug" || field.Name == "active" || field.Indexed || field.Sensitivity == identity.SensitivitySecret || field.WriteAuthorization == identity.FieldWriteSelf || field.Kind != identity.AttributeString && field.Kind != identity.AttributeBool && field.Kind != identity.AttributeInt64 {
			return OrganizationFieldsProfile{}, ErrInvalidInput
		}
		if field.Default.Kind != "" {
			defaults = append(defaults, identity.AttributeUpdate{Name: field.Name, Value: field.Default})
		}
	}
	if _, err := organizationFieldScalars(defaults); err != nil {
		return OrganizationFieldsProfile{}, err
	}
	// Only the typed, bounded schema declaration is encoded for its digest.
	// Command values themselves use named Feature scalars, never JSON wrapping.
	wire, err := json.Marshal(c.Schema)
	if err != nil {
		return OrganizationFieldsProfile{}, ErrInvalidInput
	}
	profile := OrganizationFieldsProfile{SchemaID: c.Schema.ID, SchemaVersion: c.Schema.Version, Fingerprint: sha256.Sum256(wire)}
	if _, err := (OrganizationFieldsInput{Profile: profile, Values: defaults}).FeatureFields(); err != nil {
		return OrganizationFieldsProfile{}, err
	}
	return profile, nil
}

// OrganizationFieldsInput is an independently owned selected command projection.
// Values are create defaults/replacements or update replacements only. Native
// owners must merge omitted update fields rather than clear or default them.
type OrganizationFieldsInput struct {
	Profile OrganizationFieldsProfile
	Values  []identity.AttributeUpdate
}

// Descriptor retains legacy operation framing unless typed metadata is selected.
// Its distinct schema makes older fixed-field adapters reject rather than lose
// selected field intent. Native registration must explicitly admit this profile.
func (in CommandInput) Descriptor() identity.FeatureOperation {
	d := in.Operation.Descriptor()
	if in.MemberRoles.Policy != "" {
		if in.Operation != UpdateMember || in.TeamFields.Profile != (TeamFieldsProfile{}) || in.OrganizationFields.Profile != (OrganizationFieldsProfile{}) {
			return identity.FeatureOperation{}
		}
		d.SchemaID = MemberRolesCommandSchema
		return d
	}
	if in.TeamFields.Profile != (TeamFieldsProfile{}) {
		if in.OrganizationFields.Profile != (OrganizationFieldsProfile{}) || in.Operation != CreateTeam && in.Operation != UpdateTeam {
			return identity.FeatureOperation{}
		}
		d.SchemaID = "organization-team-fields"
		return d
	}
	if in.OrganizationFields.Profile != (OrganizationFieldsProfile{}) {
		if in.Operation != Create && in.Operation != Update {
			return identity.FeatureOperation{}
		}
		d.SchemaID = "organization-fields"
	}
	return d
}

// FeatureFields maps the closed profile to exact named scalar intent. An absent
// profile emits no fields, preserving legacy command bytes. The native owner
// must still validate its configured schema and complete 128-field envelope.
func (in OrganizationFieldsInput) FeatureFields() ([]identity.FeatureField, error) {
	return ordinaryFieldsFeatureFields("organization.fields", in.Profile, in.Values)
}

func ordinaryFieldsFeatureFields(namespace string, profile OrganizationFieldsProfile, fields []identity.AttributeUpdate) ([]identity.FeatureField, error) {
	if profile == (OrganizationFieldsProfile{}) {
		if len(fields) != 0 {
			return nil, ErrInvalidInput
		}
		return nil, nil
	}
	if !safeID(profile.SchemaID) || profile.SchemaVersion == 0 || profile.Fingerprint == ([32]byte{}) {
		return nil, ErrInvalidInput
	}
	values, err := organizationFieldScalars(fields)
	if err != nil {
		return nil, err
	}
	out := []identity.FeatureField{
		{Name: namespace + ".schema-id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: profile.SchemaID}},
		{Name: namespace + ".schema-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(profile.SchemaVersion)}},
		{Name: namespace + ".fingerprint", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: hex.EncodeToString(profile.Fingerprint[:])}},
		{Name: namespace + ".count", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(len(values))}},
	}
	for i, value := range values {
		prefix := namespace + ".f" + strconv.Itoa(i)
		out = append(out, identity.FeatureField{Name: prefix + "-name", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: fields[i].Name}}, identity.FeatureField{Name: prefix + "-value", Value: value})
	}
	// This is FeatureCommandSpec's exact named-scalar accounting, including
	// the selected schema header and field-name/value entries, not JSON length.
	size := 0
	for _, field := range out {
		size += len(field.Name) + 1
		switch field.Value.Kind {
		case identity.FeatureText:
			size += len(field.Value.Text)
		case identity.FeatureBool:
			size++
		case identity.FeatureInt64, identity.FeatureUint64:
			size += 8
		case identity.FeatureBytes, identity.FeatureTime:
			return nil, ErrInvalidInput
		default:
			return nil, ErrInvalidInput
		}
		if size > 8192 {
			return nil, ErrInvalidInput
		}
	}
	return out, nil
}

func organizationFieldScalars(fields []identity.AttributeUpdate) ([]identity.FeatureValue, error) {
	if len(fields) > 16 {
		return nil, ErrInvalidInput
	}
	out := make([]identity.FeatureValue, 0, len(fields))
	size := 0
	for i, field := range fields {
		if len(field.Name) == 0 || len(field.Name) > 64 {
			return nil, ErrInvalidInput
		}
		for _, old := range fields[:i] {
			if old.Name == field.Name {
				return nil, ErrInvalidInput
			}
		}
		v := field.Value
		if v.List != nil || v.Scalar.Kind != v.Kind {
			return nil, ErrInvalidInput
		}
		value := identity.FeatureValue{}
		switch v.Kind {
		case identity.AttributeString:
			if len(v.Scalar.String) > 4096 || !utf8.ValidString(v.Scalar.String) || strings.ContainsRune(v.Scalar.String, 0) || v.Scalar.Bool || v.Scalar.Int64 != 0 || v.Scalar.Time != (time.Time{}) {
				return nil, ErrInvalidInput
			}
			value = identity.FeatureValue{Kind: identity.FeatureText, Text: v.Scalar.String}
			size += len(v.Scalar.String)
		case identity.AttributeBool:
			if v.Scalar.String != "" || v.Scalar.Int64 != 0 || v.Scalar.Time != (time.Time{}) {
				return nil, ErrInvalidInput
			}
			value = identity.FeatureValue{Kind: identity.FeatureBool, Bool: v.Scalar.Bool}
			size++
		case identity.AttributeInt64:
			if v.Scalar.String != "" || v.Scalar.Bool || v.Scalar.Time != (time.Time{}) {
				return nil, ErrInvalidInput
			}
			value = identity.FeatureValue{Kind: identity.FeatureInt64, Int64: v.Scalar.Int64}
			size += 8
		case identity.AttributeTime, identity.AttributeStringList:
			return nil, ErrInvalidInput
		default:
			return nil, ErrInvalidInput
		}
		size += len(field.Name) + 1
		if size > 8192 {
			return nil, ErrInvalidInput
		}
		out = append(out, value)
	}
	return out, nil
}

// OrganizationFieldsQuery is a trusted existing-owner read after authentication.
// Operation is exactly Get or Update; ActorID never authenticates the caller.
type OrganizationFieldsQuery struct {
	Operation      Operation
	TenantID       identity.TenantID
	ActorID        identity.UserID
	OrganizationID ID
}

// OrganizationFieldsSnapshot transfers current primary metadata and values
// under one stable organization/member generation. A zero Profile with no
// values means an older organization has no selected field record; never default
// values at read time. Other profile mismatches require explicit migration.
type OrganizationFieldsSnapshot struct {
	Organization Organization
	Actor        Member
	Profile      OrganizationFieldsProfile
	Values       []identity.AttributeUpdate
}

// OrganizationFieldsReader is an additive capability of the existing primary
// Repository. It returns owned rows and releases resources within ctx, fences
// metadata across row loading, and owns no separate authorization or workflow.
type OrganizationFieldsReader interface {
	ReadOrganizationFields(context.Context, OrganizationFieldsQuery) (OrganizationFieldsSnapshot, error)
}

// OrganizationFieldsCreateRequest retains the original create command/authority.
// Fields contain only declared typed replacements; omission fills create defaults.
type OrganizationFieldsCreateRequest struct {
	CreateRequest
	SchemaVersion uint32
	Fields        []identity.AttributeUpdate
}

// OrganizationFieldsUpdateRequest retains exact original metadata/version and
// command identity. Fields are whole-value replacements; omitted fields survive.
type OrganizationFieldsUpdateRequest struct {
	UpdateRequest
	SchemaVersion uint32
	Fields        []identity.AttributeUpdate
}

// OrganizationFieldsView keeps the comparable Organization unchanged and
// separately returns current output-permitted/redacted typed metadata.
type OrganizationFieldsView struct {
	Organization Organization
	Profile      OrganizationFieldsProfile
	Fields       []identity.AttributeUpdate
}

// OrganizationFieldsService is an explicit composition of existing organization
// authority and Identity's public resource field processor. It owns no stores,
// sessions, native transaction, HTTP route or second command lifecycle.
type OrganizationFieldsService struct {
	base      *Service
	reader    OrganizationFieldsReader
	processor *identity.ResourceAttributeProcessor
	profile   OrganizationFieldsProfile
	schema    identity.AttributeSchema
}

// NewOrganizationFieldsService snapshots the selected schema and callbacks.
// Missing existing-repository support fails closed; no raw-read fallback exists.
func NewOrganizationFieldsService(base *Service, c OrganizationFieldsConfig) (*OrganizationFieldsService, error) {
	if base == nil {
		return nil, ErrInvalidInput
	}
	reader, ok := base.repository.(OrganizationFieldsReader)
	if !ok || nilValue(reader) {
		return nil, ErrUnavailable
	}
	profile, err := c.Profile()
	if err != nil {
		return nil, err
	}
	processor, err := identity.NewResourceAttributeProcessor(c.Schema, base.policy, c.Normalize, c.Redact, identity.ResourceAttributeProcessorConfig{
		ResourceType: "organization", CreateAction: authorization.Action(Create), UpdateAction: authorization.Action(Update), ReadAction: authorization.Action(Get),
		Clock: base.config.Clock, MaximumDuration: base.config.MaximumDuration, PolicyID: base.config.PolicyID, PolicyVersion: base.config.PolicyVersion, RedactionReasons: c.RedactionReasons,
		ValidateCanonicalResourceID: func(ctx context.Context, id string) error { return base.config.ValidateCanonicalID(ctx, ID(id)) }, ValidateValue: c.Validate,
	})
	if err != nil {
		return nil, ErrInvalidInput
	}
	c.Schema.Fields = slices.Clone(c.Schema.Fields)
	return &OrganizationFieldsService{base: base, reader: reader, processor: processor, profile: profile, schema: c.Schema}, nil
}

// Profile returns immutable structural configuration, not an authority grant.
func (s *OrganizationFieldsService) Profile() OrganizationFieldsProfile {
	if s == nil {
		return OrganizationFieldsProfile{}
	}
	return s.profile
}

func (s *OrganizationFieldsService) decision(actor identity.UserID, tenant identity.TenantID, org Organization, op Operation, correlation string) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.base.config.PolicyVersion), CorrelationID: correlation, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)}, Tenant: authorization.TenantID(tenant), Action: authorization.Action(op), Resource: authorization.Resource{Type: "organization", ID: authorization.ResourceID(org.ID), Attributes: authorization.Attributes{"organization.policy-version": authorization.StringValue(strconv.FormatUint(org.Version, 10))}}}}
}

func (s *OrganizationFieldsService) validInput(version uint32, fields []identity.AttributeUpdate) error {
	if s == nil || version != s.profile.SchemaVersion {
		return ErrInvalidInput
	}
	_, err := organizationFieldScalars(fields)
	return err
}

// PrepareCreate selects ordinary fields on the existing authenticated create.
func (s *OrganizationFieldsService) PrepareCreate(ctx context.Context, r OrganizationFieldsCreateRequest) (out Command, err error) {
	defer func() {
		if recover() != nil {
			out = Command{}
			err = ErrUnavailable
		}
	}()
	if ctx == nil || s.validInput(r.SchemaVersion, r.Fields) != nil {
		return out, ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.base.config.MaximumDuration)
	defer cancel()
	out, err = s.base.PrepareCreate(bounded, r.CreateRequest)
	if err != nil {
		return Command{}, err
	}
	x := out.state.input
	values, err := s.processor.Prepare(bounded, identity.ResourceAttributePrepareRequest{TenantID: x.Binding.TenantID, ResourceID: string(x.Organization.ID), SchemaVersion: r.SchemaVersion, Updates: r.Fields, Context: s.decision(x.TargetUser.ID, x.Binding.TenantID, x.Organization, Create, r.CorrelationID)})
	if err != nil {
		return Command{}, organizationFieldsError(bounded, err)
	}
	input := OrganizationFieldsInput{Profile: s.profile, Values: values}
	if _, err := input.FeatureFields(); err != nil {
		return Command{}, err
	}
	if err := bounded.Err(); err != nil {
		return Command{}, err
	}
	if x.Session.ValidateAt(s.base.config.Clock.Now()) != nil {
		return Command{}, ErrForbidden
	}
	out.state.input.OrganizationFields = input
	out.state.input.Binding.SchemaID = out.state.input.Descriptor().SchemaID
	return out, nil
}

// PrepareUpdate permits a field-only change only when actual prepared values
// differ from the current snapshot. Native execution must repeat this exact
// no-op check while merging fields under its original aggregate/version lock.
func (s *OrganizationFieldsService) PrepareUpdate(ctx context.Context, r OrganizationFieldsUpdateRequest) (out Command, err error) {
	defer func() {
		if recover() != nil {
			out = Command{}
			err = ErrUnavailable
		}
	}()
	if ctx == nil || s.validInput(r.SchemaVersion, r.Fields) != nil {
		return out, ErrInvalidInput
	}
	return s.base.prepareUpdateFields(ctx, r.UpdateRequest, func(ctx context.Context, v View, actor identity.UserID) (OrganizationFieldsInput, bool, error) {
		snapshot, err := s.read(ctx, OrganizationFieldsQuery{Operation: Update, TenantID: v.Organization.TenantID, ActorID: actor, OrganizationID: v.Organization.ID})
		if err != nil {
			return OrganizationFieldsInput{}, false, err
		}
		if snapshot.Organization != v.Organization || snapshot.Actor != v.Actor {
			return OrganizationFieldsInput{}, false, ErrForbidden
		}
		values, err := s.processor.Prepare(ctx, identity.ResourceAttributePrepareRequest{TenantID: v.Organization.TenantID, ResourceID: string(v.Organization.ID), SchemaVersion: r.SchemaVersion, Updates: r.Fields, Context: s.decision(actor, v.Organization.TenantID, v.Organization, Update, r.CorrelationID)})
		if err != nil {
			return OrganizationFieldsInput{}, false, organizationFieldsError(ctx, err)
		}
		input := OrganizationFieldsInput{Profile: s.profile, Values: values}
		if _, err := input.FeatureFields(); err != nil {
			return OrganizationFieldsInput{}, false, err
		}
		merged := slices.Clone(snapshot.Values)
		for _, value := range values {
			found := false
			for i := range merged {
				if value.Name == merged[i].Name {
					merged[i] = value
					found = true
					break
				}
			}
			if !found {
				merged = append(merged, value)
			}
		}
		if _, err := (OrganizationFieldsInput{Profile: s.profile, Values: merged}).FeatureFields(); err != nil {
			return OrganizationFieldsInput{}, false, err
		}
		changed := false
		for _, value := range values {
			found := false
			for _, stored := range snapshot.Values {
				if value.Name == stored.Name {
					found = true
					if value.Value.Kind != stored.Value.Kind || value.Value.Scalar != stored.Value.Scalar {
						changed = true
					}
					break
				}
			}
			if !found {
				changed = true
			}
		}
		return input, changed, nil
	})
}

func (s *OrganizationFieldsService) read(ctx context.Context, q OrganizationFieldsQuery) (OrganizationFieldsSnapshot, error) {
	x, err := s.reader.ReadOrganizationFields(ctx, q)
	if err != nil {
		return OrganizationFieldsSnapshot{}, publicError(ctx, err)
	}
	if !validView(View{Organization: x.Organization, Actor: x.Actor}, q.TenantID, q.OrganizationID, q.ActorID) {
		return OrganizationFieldsSnapshot{}, ErrForbidden
	}
	if x.Profile != (OrganizationFieldsProfile{}) && x.Profile != s.profile {
		return OrganizationFieldsSnapshot{}, ErrConflict
	}
	if x.Profile == (OrganizationFieldsProfile{}) && len(x.Values) != 0 {
		return OrganizationFieldsSnapshot{}, ErrUnavailable
	}
	if _, err := (OrganizationFieldsInput{Profile: x.Profile, Values: x.Values}).FeatureFields(); err != nil {
		return OrganizationFieldsSnapshot{}, ErrUnavailable
	}
	for _, value := range x.Values {
		found := false
		for _, field := range s.schema.Fields {
			if value.Name == field.Name && value.Value.Kind == field.Kind {
				found = true
				break
			}
		}
		if !found {
			return OrganizationFieldsSnapshot{}, ErrUnavailable
		}
	}
	return x, nil
}

// Get authenticates the existing exact organization read and returns fields only
// after current output policy/redaction and a same-owner generation recheck.
func (s *OrganizationFieldsService) Get(ctx context.Context, r ReadRequest) (out OrganizationFieldsView, err error) {
	defer func() {
		if recover() != nil {
			out = OrganizationFieldsView{}
			err = ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || !validReadRequest(r, Get) {
		return out, ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.base.config.MaximumDuration)
	defer cancel()
	if s.base.config.ValidateCanonicalID(bounded, r.OrganizationID) != nil {
		return out, ErrInvalidInput
	}
	observed, actor, err := s.base.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	q := OrganizationFieldsQuery{Operation: Get, TenantID: r.Authentication.TenantID, ActorID: actor, OrganizationID: r.OrganizationID}
	before, err := s.read(bounded, q)
	if err != nil {
		return out, err
	}
	values, err := s.processor.Project(bounded, identity.ResourceAttributeProjectRequest{TenantID: q.TenantID, ResourceID: string(q.OrganizationID), SchemaVersion: s.profile.SchemaVersion, Values: before.Values, Context: s.decision(actor, q.TenantID, before.Organization, Get, r.CorrelationID)})
	if err != nil {
		return out, organizationFieldsError(bounded, err)
	}
	if _, current, err := s.base.authenticate(bounded, r.Authentication); err != nil || current != actor {
		if err != nil {
			return out, err
		}
		return out, ErrForbidden
	}
	fresh, err := s.read(bounded, q)
	if err != nil {
		return out, err
	}
	if before.Organization != fresh.Organization || before.Actor != fresh.Actor || before.Profile != fresh.Profile || !equalOrganizationFields(before.Values, fresh.Values) || observed.ValidateAt(s.base.config.Clock.Now()) != nil {
		return out, ErrForbidden
	}
	if err := bounded.Err(); err != nil {
		return out, err
	}
	return OrganizationFieldsView{Organization: fresh.Organization, Profile: fresh.Profile, Fields: values}, nil
}

func equalOrganizationFields(a, b []identity.AttributeUpdate) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Name != b[i].Name || a[i].Value.Kind != b[i].Value.Kind || a[i].Value.Scalar != b[i].Value.Scalar {
			return false
		}
	}
	return true
}

func organizationFieldsError(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	var invalid identity.InvalidInputError
	if errors.As(err, &invalid) {
		return ErrInvalidInput
	}
	return publicError(ctx, err)
}
