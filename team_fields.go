package organization

import (
	"context"
	"slices"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// TeamFieldsConfig reuses the ordinary closed organization scalar schema:
// <=16 string/bool/int64 declarations, <=64-byte names, <=4096-byte strings,
// no secret/indexed/self-write fields and no unbounded JSON. The existing
// organization-scoped team action remains the sole permission owner.
type TeamFieldsConfig OrganizationFieldsConfig

// TeamFieldsProfile is the same immutable structural schema identity, not team
// authority. Exact command framing and tenant/organization/team bindings are
// independently required; sharing a declaration does not share permissions.
type TeamFieldsProfile = OrganizationFieldsProfile

// Profile validates the same closed declarations and schema fingerprint as
// OrganizationFieldsConfig. Its conservative shared default budget is retained.
func (c TeamFieldsConfig) Profile() (TeamFieldsProfile, error) {
	return OrganizationFieldsConfig(c).Profile()
}

// TeamFieldsInput contains only owned defaults/create values or update
// replacements. Native execution merges omitted fields under the existing
// organization/team locks and repeats actual-change and exact-version checks.
type TeamFieldsInput struct {
	Profile TeamFieldsProfile
	Values  []identity.AttributeUpdate
}

// FeatureFields emits the exact selected team scalar namespace, not a JSON
// payload. The complete header/name/kind/value envelope is bounded at 8192 bytes;
// native adapters must also validate the complete command and selected schema.
func (in TeamFieldsInput) FeatureFields() ([]identity.FeatureField, error) {
	return ordinaryFieldsFeatureFields("team.fields", in.Profile, in.Values)
}

// TeamFieldsQuery is a trusted existing-owner read for one exact child. ActorID
// comes from the authenticated session; the query grants no authority by itself.
type TeamFieldsQuery struct {
	Operation              Operation
	TenantID               identity.TenantID
	ActorID                identity.UserID
	OrganizationID, TeamID ID
}

// TeamFieldsSnapshot binds values/profile to one current parent, manager and
// team generation. Legacy absence is exactly a zero profile with no values.
type TeamFieldsSnapshot struct {
	Organization Organization
	Actor        Member
	Team         Team
	Profile      TeamFieldsProfile
	Values       []identity.AttributeUpdate
}

// TeamFieldsReader is optional support on the same repository as raw teams.
// It returns one bounded primary snapshot, preserves current organization/team
// state and must honor context. Missing selected support never falls back to
// a raw projection that would drop fields. Calls support independent concurrency.
type TeamFieldsReader interface {
	ReadTeamFields(context.Context, TeamFieldsQuery) (TeamFieldsSnapshot, error)
}

// TeamFieldsCreateRequest adds declared metadata to the original team create.
// Omission applies selected create defaults only after existing manager admission.
type TeamFieldsCreateRequest struct {
	CreateTeamRequest
	SchemaVersion uint32
	Fields        []identity.AttributeUpdate
}

// TeamFieldsUpdateRequest retains the original organization/team versions and
// required name. Omitted metadata survives; actual field-only change is allowed.
type TeamFieldsUpdateRequest struct {
	UpdateTeamRequest
	SchemaVersion uint32
	Fields        []identity.AttributeUpdate
}

// TeamFieldsView separately projects current output-permitted/redacted values.
// The existing Organization and Team snapshots remain comparable and unchanged.
type TeamFieldsView struct {
	Organization Organization
	Team         Team
	Profile      TeamFieldsProfile
	Fields       []identity.AttributeUpdate
}

// TeamFieldsService composes the existing team owner and the public resource
// field processor. It owns no new permission, storage, session or transaction.
type TeamFieldsService struct {
	base      *Service
	reader    TeamFieldsReader
	processor *identity.ResourceAttributeProcessor
	profile   TeamFieldsProfile
	schema    identity.AttributeSchema
}

// NewTeamFieldsService requires the existing team lifecycle profile and selected
// same-repository snapshot support. Construction snapshots schema/callback
// selection and performs no IO.
func NewTeamFieldsService(base *Service, c TeamFieldsConfig) (*TeamFieldsService, error) {
	if base == nil || base.config.Teams.MaximumTeams == 0 || base.config.Teams.LifecycleVersion != 1 {
		return nil, ErrInvalidInput
	}
	reader, ok := base.repository.(TeamFieldsReader)
	if !ok || nilValue(reader) {
		return nil, ErrUnavailable
	}
	profile, err := c.Profile()
	if err != nil {
		return nil, err
	}
	processor, err := identity.NewResourceAttributeProcessor(c.Schema, base.policy, c.Normalize, c.Redact, identity.ResourceAttributeProcessorConfig{
		ResourceType: "organization", CreateAction: authorization.Action(CreateTeam), UpdateAction: authorization.Action(UpdateTeam), ReadAction: authorization.Action(GetTeam),
		Clock: base.config.Clock, MaximumDuration: base.config.MaximumDuration, PolicyID: base.config.PolicyID, PolicyVersion: base.config.PolicyVersion, RedactionReasons: c.RedactionReasons,
		ValidateCanonicalResourceID: func(ctx context.Context, id string) error { return base.config.ValidateCanonicalID(ctx, ID(id)) }, ValidateValue: c.Validate,
	})
	if err != nil {
		return nil, ErrInvalidInput
	}
	c.Schema.Fields = slices.Clone(c.Schema.Fields)
	return &TeamFieldsService{base: base, reader: reader, processor: processor, profile: profile, schema: c.Schema}, nil
}

// Profile returns immutable schema structure, not a permission grant.
func (s *TeamFieldsService) Profile() TeamFieldsProfile {
	if s == nil {
		return TeamFieldsProfile{}
	}
	return s.profile
}

func (s *TeamFieldsService) decision(actor identity.UserID, tenant identity.TenantID, org Organization, team Team, op Operation, correlation string) authorization.DecisionContext {
	// Team actions are already organization-scoped in Service.authorize. Bind
	// the exact child and both epochs without inventing another permission owner.
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(s.base.config.PolicyVersion), CorrelationID: correlation, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)}, Action: authorization.Action(op), Resource: authorization.Resource{Type: "organization", ID: authorization.ResourceID(org.ID), Attributes: authorization.Attributes{
		"organization.policy-version": authorization.StringValue(strconv.FormatUint(org.Version, 10)), "organization.team-id": authorization.StringValue(string(team.ID)), "organization.team-version": authorization.StringValue(strconv.FormatUint(team.Version, 10)),
	}}}}
}

func (s *TeamFieldsService) validInput(version uint32, fields []identity.AttributeUpdate) error {
	if s == nil || version != s.profile.SchemaVersion {
		return ErrInvalidInput
	}
	_, err := organizationFieldScalars(fields)
	return err
}

// PrepareCreate selects typed fields after existing exact-version team-create
// admission. Its distinct schema makes fixed-field legacy adapters fail closed.
func (s *TeamFieldsService) PrepareCreate(ctx context.Context, r TeamFieldsCreateRequest) (out Command, err error) {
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
	out, err = s.base.PrepareCreateTeam(bounded, r.CreateTeamRequest)
	if err != nil {
		return Command{}, err
	}
	x := out.state.input
	values, err := s.processor.Prepare(bounded, identity.ResourceAttributePrepareRequest{TenantID: x.Binding.TenantID, ResourceID: string(x.Organization.ID), SchemaVersion: r.SchemaVersion, Updates: r.Fields, Context: s.decision(x.TargetUser.ID, x.Binding.TenantID, x.Organization, x.Team, CreateTeam, r.CorrelationID)})
	if err != nil {
		return Command{}, organizationFieldsError(bounded, err)
	}
	input := TeamFieldsInput{Profile: s.profile, Values: values}
	if _, err := input.FeatureFields(); err != nil {
		return Command{}, err
	}
	if err := bounded.Err(); err != nil {
		return Command{}, err
	}
	if x.Session.ValidateAt(s.base.config.Clock.Now()) != nil {
		return Command{}, ErrForbidden
	}
	out.state.input.TeamFields = input
	out.state.input.Binding.SchemaID = out.state.input.Descriptor().SchemaID
	return out, nil
}

// PrepareUpdate permits actual metadata-only change, never an unconditional
// same-name bypass. The native owner must repeat this check under its one Work.
func (s *TeamFieldsService) PrepareUpdate(ctx context.Context, r TeamFieldsUpdateRequest) (out Command, err error) {
	defer func() {
		if recover() != nil {
			out = Command{}
			err = ErrUnavailable
		}
	}()
	if ctx == nil || s.validInput(r.SchemaVersion, r.Fields) != nil {
		return out, ErrInvalidInput
	}
	return s.base.prepareTeamLifecycleFields(ctx, r.UpdateTeamRequest, UpdateTeam, func(ctx context.Context, v View, actor identity.UserID) (TeamFieldsInput, bool, error) {
		snapshot, err := s.read(ctx, TeamFieldsQuery{Operation: UpdateTeam, TenantID: v.Organization.TenantID, ActorID: actor, OrganizationID: v.Organization.ID, TeamID: v.Team.ID})
		if err != nil {
			return TeamFieldsInput{}, false, err
		}
		if snapshot.Organization != v.Organization || snapshot.Actor != v.Actor || snapshot.Team != v.Team {
			return TeamFieldsInput{}, false, ErrForbidden
		}
		values, err := s.processor.Prepare(ctx, identity.ResourceAttributePrepareRequest{TenantID: v.Organization.TenantID, ResourceID: string(v.Organization.ID), SchemaVersion: r.SchemaVersion, Updates: r.Fields, Context: s.decision(actor, v.Organization.TenantID, v.Organization, v.Team, UpdateTeam, r.CorrelationID)})
		if err != nil {
			return TeamFieldsInput{}, false, organizationFieldsError(ctx, err)
		}
		input := TeamFieldsInput{Profile: s.profile, Values: values}
		if _, err := input.FeatureFields(); err != nil {
			return TeamFieldsInput{}, false, err
		}
		merged := slices.Clone(snapshot.Values)
		changed := false
		for _, value := range values {
			found := false
			for i, stored := range merged {
				if value.Name == stored.Name {
					found = true
					if value.Value.Kind != stored.Value.Kind || value.Value.Scalar != stored.Value.Scalar {
						changed = true
					}
					merged[i] = value
					break
				}
			}
			if !found {
				changed = true
				merged = append(merged, value)
			}
		}
		if _, err := (TeamFieldsInput{Profile: s.profile, Values: merged}).FeatureFields(); err != nil {
			return TeamFieldsInput{}, false, err
		}
		return input, changed, nil
	})
}

func (s *TeamFieldsService) read(ctx context.Context, q TeamFieldsQuery) (TeamFieldsSnapshot, error) {
	x, err := s.reader.ReadTeamFields(ctx, q)
	if err != nil {
		return TeamFieldsSnapshot{}, publicError(ctx, err)
	}
	if !validView(View{Organization: x.Organization, Actor: x.Actor}, q.TenantID, q.OrganizationID, q.ActorID) || x.Actor.Role != RoleOwner && x.Actor.Role != RoleAdministrator || !validTeam(x.Team, q.TenantID, q.OrganizationID) || x.Team.ID != q.TeamID {
		return TeamFieldsSnapshot{}, ErrForbidden
	}
	if x.Profile != (TeamFieldsProfile{}) && x.Profile != s.profile {
		return TeamFieldsSnapshot{}, ErrConflict
	}
	if _, err := (TeamFieldsInput{Profile: x.Profile, Values: x.Values}).FeatureFields(); err != nil {
		return TeamFieldsSnapshot{}, ErrUnavailable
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
			return TeamFieldsSnapshot{}, ErrUnavailable
		}
	}
	return x, nil
}

// Get uses the existing manager-only exact-team read action and current resource
// output policy/redaction. It rereads the same primary snapshot and session
// generation before disclosure. No defaults or raw-read fallback are applied.
func (s *TeamFieldsService) Get(ctx context.Context, r TeamReadRequest) (out TeamFieldsView, err error) {
	defer func() {
		if recover() != nil {
			out = TeamFieldsView{}
			err = ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || !safeID(string(r.OrganizationID)) || !safeID(string(r.TeamID)) || !safeID(r.CorrelationID) || r.Limit != 0 || r.Cursor != "" {
		return out, ErrInvalidInput
	}
	bounded, cancel := context.WithTimeout(ctx, s.base.config.MaximumDuration)
	defer cancel()
	if s.base.config.ValidateCanonicalID(bounded, r.OrganizationID) != nil || s.base.config.ValidateCanonicalID(bounded, r.TeamID) != nil {
		return out, ErrInvalidInput
	}
	observed, actor, err := s.base.authenticate(bounded, r.Authentication)
	if err != nil {
		return out, err
	}
	q := TeamFieldsQuery{Operation: GetTeam, TenantID: r.Authentication.TenantID, ActorID: actor, OrganizationID: r.OrganizationID, TeamID: r.TeamID}
	before, err := s.read(bounded, q)
	if err != nil {
		return out, err
	}
	// Schema-specific output permission cannot replace the existing GetTeam
	// admission that protects the unchanged parent/team metadata in this view.
	if err := s.base.authorize(bounded, actor, q.TenantID, q.OrganizationID, before.Organization.Version, GetTeam, r.CorrelationID); err != nil {
		return out, err
	}
	values, err := s.processor.Project(bounded, identity.ResourceAttributeProjectRequest{TenantID: q.TenantID, ResourceID: string(q.OrganizationID), SchemaVersion: s.profile.SchemaVersion, Values: before.Values, Context: s.decision(actor, q.TenantID, before.Organization, before.Team, GetTeam, r.CorrelationID)})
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
	if before.Organization != fresh.Organization || before.Actor != fresh.Actor || before.Team != fresh.Team || before.Profile != fresh.Profile || !equalOrganizationFields(before.Values, fresh.Values) || observed.ValidateAt(s.base.config.Clock.Now()) != nil {
		return out, ErrForbidden
	}
	if err := bounded.Err(); err != nil {
		return out, err
	}
	return TeamFieldsView{Organization: fresh.Organization, Team: fresh.Team, Profile: fresh.Profile, Fields: values}, nil
}
