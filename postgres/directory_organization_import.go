package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

const directoryOrganizationImport = organization.Operation("identity.organization.directory-import")

func directoryOrganizationImportOperation() identity.FeatureOperation {
	return identity.FeatureOperation{
		Owner: "organization", OperationID: string(directoryOrganizationImport), SchemaID: "organization-directory-import",
		SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged,
	}
}

// DirectoryOrganizationImportConfig opts in one exact trusted directory.
// AdmissionKey seals the exact authorization preparation for the existing
// coordinator; it is not a workload credential or a new journal. Share it
// only with replicas of this composition and retain it across original retries.
type DirectoryOrganizationImportConfig struct {
	TenantID             identity.TenantID
	SourceID             organization.DirectorySourceID
	ActorID              identity.ActorID
	ActorPolicyNamespace string
	AdmissionKey         [32]byte
}

func (DirectoryOrganizationImportConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.DirectoryOrganizationImportConfig(redacted)"))
}

func (DirectoryOrganizationImportConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func (c DirectoryOrganizationImportConfig) valid() bool {
	return c.AdmissionKey != ([32]byte{}) && scope(string(c.TenantID)) && scope(string(c.SourceID)) &&
		scope(string(c.ActorID)) && scope(c.ActorPolicyNamespace)
}

// DirectoryOrganizationImportRequest is trusted native input, not a transport
// payload. The embedding application authenticates SourceCaller independently
// of the human Owner bearer and obtains ActorAuthorityVersion on the primary.
// A signed snapshot or knowledge of a canonical ID alone grants no permission.
// Name and Slug apply only to active creation, where the normal creator's
// independent organization create policy still applies.
type DirectoryOrganizationImportRequest struct {
	Owner                       organization.Authentication
	CommandID                   identity.CommandID
	Snapshot                    organization.DirectoryOrganizationImportSnapshot
	SourceCaller                authorization.DecisionContext
	ActorAuthorityVersion       uint64
	ExpectedOrganizationVersion uint64
	Name, Slug, CorrelationID   string
}

func (DirectoryOrganizationImportRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organization.postgres.DirectoryOrganizationImportRequest(redacted)"))
}

func (DirectoryOrganizationImportRequest) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func (c DirectoryOrganizationImportConfig) correlationPrefix() string {
	// Scope components have passed scope(), which excludes NUL.
	wire := strings.Join([]string{string(c.TenantID), string(c.SourceID), string(c.ActorID), c.ActorPolicyNamespace}, "\x00")
	digest := sha256.Sum256([]byte("organization.directory-import.correlation.v1\x00" + wire))
	return "odi-" + base64.RawURLEncoding.EncodeToString(digest[:16]) + "-"
}

func (c DirectoryOrganizationImportConfig) correlation(original string, initial bool) string {
	digest := sha256.Sum256([]byte(original))
	mode := "update-"
	if initial {
		mode = "create-"
	}
	return c.correlationPrefix() + mode + base64.RawURLEncoding.EncodeToString(digest[:16])
}

type directoryOrganizationImportIntent struct {
	snapshot     organization.DirectoryOrganizationImportSnapshot
	actorVersion uint64
	validUntil   time.Time
}

// PrepareDirectoryOrganizationImport checks both parties before opening Work
// and seals one immutable original intent. Native Apply checks the original
// session and workload epoch again inside the existing command transaction.
func (s *Service) PrepareDirectoryOrganizationImport(ctx context.Context, req DirectoryOrganizationImportRequest, network string) (out PreparedCommand, err error) {
	defer func() {
		if recover() != nil {
			out, err = PreparedCommand{}, organization.ErrUnavailable
		}
	}()
	if s == nil || ctx == nil || !s.participant.config.DirectoryImport.valid() || req.Snapshot.Validate() != nil ||
		req.ActorAuthorityVersion == 0 || !scope(req.CorrelationID) || req.Owner.TenantID != req.Snapshot.TenantID {
		return out, organization.ErrInvalidInput
	}
	c := s.participant.config.DirectoryImport
	if c.TenantID != req.Snapshot.TenantID || c.SourceID != req.Snapshot.SourceID {
		return out, organization.ErrForbidden
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Core.MaximumDuration)
	defer cancel()
	started := s.config.Core.Clock.Now()
	if err = s.authorizeDirectoryImportSource(bounded, req.Snapshot.OrganizationID, req.SourceCaller); err != nil {
		return out, err
	}
	if s.config.Core.ValidateCanonicalID(bounded, req.Snapshot.OrganizationID) != nil {
		return out, organization.ErrInvalidInput
	}
	x, err := s.directoryImportOwnerInput(bounded, req)
	if err != nil {
		return out, err
	}
	if err = s.authorizeDirectoryImportHuman(bounded, x.Binding, req.ExpectedOrganizationVersion, directoryOrganizationImport); err != nil {
		return out, err
	}
	fields, err := sessionpg.OriginalSessionFields(x.Session.Session)
	if err != nil {
		return out, organization.ErrForbidden
	}
	op := directoryOrganizationImportOperation()
	b := x.Binding
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.CorrelationID = c.correlation(b.CorrelationID, req.ExpectedOrganizationVersion == 0)
	spec := identity.FeatureCommandSpec{Binding: b, Operation: op}
	validUntil := started.Add(20 * time.Second)
	if x.Session.ValidUntil().Before(validUntil) {
		validUntil = x.Session.ValidUntil()
	}
	spec.Fields = append(fields, text("import-external", string(req.Snapshot.ExternalID)),
		number("import-source-version", req.Snapshot.SourceVersion), number("import-source-state", uint64(req.Snapshot.State)),
		number("import-workload-version", req.ActorAuthorityVersion), text("import-until", validUntil.UTC().Format(time.RFC3339Nano)),
		number("version", req.ExpectedOrganizationVersion), text("slug", x.Organization.Slug), text("name", x.Organization.Name),
		number("actor-version", x.Actor.Version), number("actor-authorization", x.Actor.AuthorizationVersion))
	seal, err := c.seal(spec)
	if err != nil {
		return out, organization.ErrUnavailable
	}
	spec.Fields = append(spec.Fields, text("import-seal", hex.EncodeToString(seal)))
	native, err := identity.NewFeatureSessionCommand(spec, x.Bearer)
	if err != nil {
		return out, organization.ErrInvalidInput
	}
	var at time.Time
	if err = s.participant.repository.pool.Raw().QueryRow(bounded, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		return out, storageError(bounded, err)
	}
	native, counters, err := s.config.Risk.PrepareCommandCounters(native, risk.Subject{
		Actor: string(b.ActorID), Resource: b.RecordID, Network: network,
	}, at.UTC())
	if err != nil {
		return out, organization.ErrForbidden
	}
	plan, err := s.plan(native, counters, at.UTC())
	if err != nil {
		return out, err
	}
	return PreparedCommand{state: &preparedState{owner: s, native: native, plan: plan, binding: b,
		directoryImportCaller: req.SourceCaller.Clone()}}, nil
}

func (s *Service) authorizeDirectoryImportSource(ctx context.Context, id organization.ID, caller authorization.DecisionContext) error {
	config := s.participant.config.DirectoryImport
	r := caller.Request
	revision := authorization.Revision(s.config.Core.PolicyVersion)
	if caller.PolicyRevision != revision || r.Tenant != authorization.TenantID(config.TenantID) ||
		r.Subject.Kind != authorization.SubjectServiceAccount || r.Subject.ID != authorization.SubjectID(config.ActorID) ||
		r.Action != authorization.Action(directoryOrganizationImport) || r.Resource.Type != "identity.organization" ||
		r.Resource.ID != authorization.ResourceID(id) || caller.Validate() != nil {
		return organization.ErrForbidden
	}
	checked := caller.Clone()
	checked.Request.Environment.Time = s.config.Core.Clock.Now()
	decision, err := s.config.Authorization.Decide(ctx, checked)
	if err != nil {
		return storageError(ctx, err)
	}
	if decision.Outcome != authorization.Allow || decision.Revision != revision || ctx.Err() != nil {
		return organization.ErrForbidden
	}
	return nil
}

func (s *Service) authorizeDirectoryImportHuman(ctx context.Context, b identity.CommandBinding, version uint64, operation organization.Operation) error {
	revision := authorization.Revision(s.config.Core.PolicyVersion)
	decision, err := s.config.Authorization.Decide(ctx, authorization.DecisionContext{
		PolicyRevision: revision, CorrelationID: b.CorrelationID,
		Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID),
			Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.ActorID)},
			Action:  authorization.Action(operation),
			Resource: authorization.Resource{Type: "organization", ID: authorization.ResourceID(b.RecordID), Attributes: authorization.Attributes{
				"organization.policy-version": authorization.StringValue(fmt.Sprint(version)),
			}}, Environment: authorization.Environment{Time: s.config.Core.Clock.Now()}},
	})
	if err != nil {
		return storageError(ctx, err)
	}
	if decision.Outcome != authorization.Allow || decision.Revision != revision || ctx.Err() != nil {
		return organization.ErrForbidden
	}
	return nil
}

func (s *Service) directoryImportOwnerInput(ctx context.Context, req DirectoryOrganizationImportRequest) (organization.CommandInput, error) {
	if req.ExpectedOrganizationVersion == 0 {
		if req.Snapshot.State != organization.DirectoryOrganizationSourcePresent {
			return organization.CommandInput{}, organization.ErrForbidden
		}
		c, err := s.core.PrepareCreate(ctx, organization.CreateRequest{Authentication: req.Owner, CommandID: req.CommandID,
			ID: req.Snapshot.OrganizationID, Slug: req.Slug, Name: req.Name, CorrelationID: req.CorrelationID})
		if err != nil {
			return organization.CommandInput{}, err
		}
		return c.Input()
	}
	if req.Name != "" || req.Slug != "" {
		return organization.CommandInput{}, organization.ErrInvalidInput
	}
	observed, user, err := s.directoryImportSession(ctx, req.Owner)
	if err != nil {
		return organization.CommandInput{}, err
	}
	q := organization.Query{Operation: organization.Get, TenantID: req.Snapshot.TenantID, ActorID: user, OrganizationID: req.Snapshot.OrganizationID}
	if req.Snapshot.State == organization.DirectoryOrganizationSourceTombstone {
		if s.config.Core.Lifecycle.Version != 1 {
			return organization.CommandInput{}, organization.ErrForbidden
		}
		q.Lifecycle = true
	}
	v, err := s.participant.repository.Read(ctx, q)
	if err != nil {
		return organization.CommandInput{}, err
	}
	if !v.Actor.Active || v.Actor.Role != organization.RoleOwner || v.Actor.UserID != user {
		return organization.CommandInput{}, organization.ErrForbidden
	}
	if v.Organization.Version != req.ExpectedOrganizationVersion {
		return organization.CommandInput{}, organization.ErrConflict
	}
	return organization.CommandInput{
		Binding: identity.CommandBinding{CommandID: req.CommandID, TenantID: q.TenantID, UserID: user, ActorID: identity.ActorID(user),
			ActorKind: authorization.SubjectUser, PolicyID: s.config.Core.PolicyID, PolicyVersion: s.config.Core.PolicyVersion,
			CorrelationID: req.CorrelationID, RecordID: string(q.OrganizationID)},
		Session: observed, Actor: v.Actor, Bearer: req.Owner.Bearer,
	}, nil
}

func (s *Service) directoryImportSession(ctx context.Context, a organization.Authentication) (session.GetResult, identity.UserID, error) {
	token, err := session.ParseToken(a.Bearer.Token())
	if err != nil {
		return session.GetResult{}, "", organization.ErrForbidden
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		return session.GetResult{}, "", organization.ErrForbidden
	}
	observed, err := s.config.Sessions.Get(ctx, session.GetRequest{TenantID: a.TenantID, Credential: credential})
	if err != nil {
		return session.GetResult{}, "", storageError(ctx, err)
	}
	if observed.ValidateAt(s.config.Core.Clock.Now()) != nil {
		return session.GetResult{}, "", organization.ErrForbidden
	}
	original, err := observed.Session.Bindings()
	if err != nil || original.TenantID != a.TenantID {
		return session.GetResult{}, "", organization.ErrForbidden
	}
	return observed, original.UserID, nil
}

func (c DirectoryOrganizationImportConfig) seal(spec identity.FeatureCommandSpec) ([]byte, error) {
	fields := make([]identity.FeatureField, 0, len(spec.Fields))
	for _, field := range spec.Fields {
		if field.Name != "organization.import-seal" && !strings.HasPrefix(field.Name, "counter.") {
			fields = append(fields, field)
		}
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].Name < fields[j].Name })
	spec.Fields = fields
	wire, err := json.Marshal(struct {
		Command   identity.FeatureCommandSpec
		Source    organization.DirectorySourceID
		Workload  identity.ActorID
		Namespace string
	}{spec, c.SourceID, c.ActorID, c.ActorPolicyNamespace})
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, c.AdmissionKey[:])
	_, _ = mac.Write([]byte("organization.directory-import.admission.v1\x00"))
	_, _ = mac.Write(wire)
	return mac.Sum(nil), nil
}

func (p *Contributor) decodeDirectoryImport(s identity.FeatureCommandSpec) (nativeCommand, error) {
	fail := func() (nativeCommand, error) { return nativeCommand{}, organization.ErrInvalidInput }
	c := p.config.DirectoryImport
	if !c.valid() || s.Operation != directoryOrganizationImportOperation() || s.Binding.TenantID != c.TenantID ||
		!strings.HasPrefix(s.Binding.CorrelationID, c.correlationPrefix()) ||
		s.Binding.UserID != identity.UserID(s.Binding.ActorID) {
		return fail()
	}
	fields := make(map[string]identity.FeatureValue)
	var original []identity.FeatureField
	for _, f := range s.Fields {
		switch {
		case strings.HasPrefix(f.Name, "source-session."):
			original = append(original, f)
		case strings.HasPrefix(f.Name, "organization."):
			fields[f.Name] = f.Value
		case strings.HasPrefix(f.Name, "counter."):
		default:
			return fail()
		}
	}
	textKeys := []string{"import-external", "import-until", "import-seal", "slug", "name"}
	numberKeys := []string{"import-source-version", "import-source-state", "import-workload-version", "version", "actor-version", "actor-authorization"}
	if len(fields) != len(textKeys)+len(numberKeys) {
		return fail()
	}
	for _, key := range textKeys {
		if fields["organization."+key].Kind != identity.FeatureText {
			return fail()
		}
	}
	for _, key := range numberKeys {
		if fields["organization."+key].Kind != identity.FeatureUint64 {
			return fail()
		}
	}
	t := func(key string) string { return fields["organization."+key].Text }
	n := func(key string) uint64 { return fields["organization."+key].Uint64 }
	provided, err := hex.DecodeString(t("import-seal"))
	want, sealErr := c.seal(s)
	if err != nil || sealErr != nil || !hmac.Equal(provided, want) {
		return fail()
	}
	until, err := time.Parse(time.RFC3339Nano, t("import-until"))
	if err != nil || until.IsZero() || n("import-workload-version") == 0 || n("import-source-state") > 2 {
		return fail()
	}
	b := s.Binding
	snapshot := organization.DirectoryOrganizationImportSnapshot{TenantID: b.TenantID, SourceID: c.SourceID,
		ExternalID: organization.DirectoryExternalID(t("import-external")), OrganizationID: organization.ID(b.RecordID),
		SourceVersion: n("import-source-version"), State: organization.DirectoryOrganizationSourceState(n("import-source-state"))} // #nosec G115 -- the check above rejects an import-source-state above 2.
	if snapshot.Validate() != nil {
		return fail()
	}
	sessionRecord, err := sessionpg.OriginalSessionFromFields(b.TenantID, b.UserID, original)
	if err != nil {
		return fail()
	}
	version := n("version")
	actor := organization.Member{OrganizationID: snapshot.OrganizationID, TenantID: b.TenantID, UserID: b.UserID,
		Role: organization.RoleOwner, Version: n("actor-version"), AuthorizationVersion: n("actor-authorization"), Active: true}
	if version == 0 && (snapshot.State != organization.DirectoryOrganizationSourcePresent || t("slug") == "" || t("name") == "" ||
		actor.Version != 0 || actor.AuthorizationVersion != 0) ||
		version > 0 && (t("slug") != "" || t("name") != "" || actor.Version == 0 || actor.AuthorizationVersion == 0) {
		return fail()
	}
	return nativeCommand{spec: s, operation: directoryOrganizationImport,
		org:   organization.Organization{ID: snapshot.OrganizationID, TenantID: b.TenantID, Version: version, Slug: t("slug"), Name: t("name")},
		actor: actor, original: sessionRecord, until: until,
		directoryImport: &directoryOrganizationImportIntent{snapshot: snapshot, actorVersion: n("import-workload-version"), validUntil: until}}, nil
}

func (p *Contributor) checkDirectoryImportSource(ctx context.Context, w kernel.Work, c nativeCommand) error {
	scope := authority.AuthorityScope{TenantID: authorization.TenantID(p.config.DirectoryImport.TenantID),
		PolicyNamespace: p.config.DirectoryImport.ActorPolicyNamespace, SubjectID: authorization.SubjectID(p.config.DirectoryImport.ActorID)}
	if err := authority.RequireAuthority(ctx, w, scope, c.directoryImport.actorVersion, time.Minute); err != nil {
		return authorityError(err)
	}
	at, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !at.Before(c.directoryImport.validUntil) || c.directoryImport.validUntil.After(at.Add(20*time.Second)) {
		return identity.ForbiddenError{}
	}
	return nil
}

func commandOrganizationSuccessor(c nativeCommand) uint64 {
	if c.directoryImport != nil && c.org.Version != 0 {
		return c.org.Version
	}
	return c.org.Version + 1
}

func (s *Service) executeDirectoryOrganizationImport(ctx context.Context, p *preparedState, work *unitOfWork) (out organization.StoreResult, err error) {
	var attempted bool
	defer func() {
		if recover() != nil {
			out, err = organization.StoreResult{}, organization.ErrUnavailable
			if attempted {
				out = mutationResult(p.binding, unknown(p.binding))
				err = identity.UnknownCommitError{CommandID: p.binding.CommandID}
			}
		}
	}()
	bounded, cancel := context.WithTimeout(ctx, s.config.Core.MaximumDuration)
	defer cancel()
	native, err := s.participant.decode(p.native)
	if err != nil {
		return organization.StoreResult{}, err
	}
	if err := s.authorizeDirectoryImportSource(bounded, native.org.ID, p.directoryImportCaller); err != nil {
		return organization.StoreResult{}, err
	}
	if err := s.authorizeDirectoryImportHuman(bounded, p.binding, native.org.Version, directoryOrganizationImport); err != nil {
		return organization.StoreResult{}, err
	}
	if native.org.Version == 0 {
		if err := s.authorizeDirectoryImportHuman(bounded, p.binding, 0, organization.Create); err != nil {
			return organization.StoreResult{}, err
		}
	}
	token, ok := p.native.SessionToken()
	if !ok {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	auth := organization.Authentication{TenantID: p.binding.TenantID, Bearer: token}
	_, current, err := s.directoryImportSession(bounded, auth)
	if err != nil || current != p.binding.UserID {
		return organization.StoreResult{}, organization.ErrForbidden
	}
	attempted = true
	return work.Execute(bounded, p.core)
}

// RecoverDirectoryOrganizationImport rechecks current workload and human
// authority before requesting the retained coordinator result. The binding
// and source mapping are not fresh permission and recovery never reruns it.
func (s *Service) RecoverDirectoryOrganizationImport(ctx context.Context, human organization.Authentication, caller authorization.DecisionContext, original Recovery) (out organization.StoreResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = organization.StoreResult{}, organization.ErrUnavailable
		}
	}()
	b := original.Binding
	if ctx == nil || s == nil || !s.participant.config.DirectoryImport.valid() || b.ValidateFor(directoryOrganizationImportOperation()) != nil ||
		b.TenantID != s.participant.config.DirectoryImport.TenantID || human.TenantID != b.TenantID ||
		b.ActorKind != authorization.SubjectUser || b.UserID != identity.UserID(b.ActorID) ||
		!strings.HasPrefix(b.CorrelationID, s.participant.config.DirectoryImport.correlationPrefix()) ||
		b.PolicyID != s.config.Core.PolicyID || b.PolicyVersion != s.config.Core.PolicyVersion {
		return out, organization.ErrForbidden
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Core.MaximumDuration)
	defer cancel()
	if err := s.authorizeDirectoryImportSource(bounded, organization.ID(b.RecordID), caller); err != nil {
		return out, err
	}
	config := s.participant.config.DirectoryImport
	store, err := authority.NewAuthorityStore(s.participant.repository.pool.Raw(), s.config.Core.MaximumDuration)
	if err != nil {
		return out, organization.ErrUnavailable
	}
	sourceScope := authority.AuthorityScope{TenantID: authorization.TenantID(b.TenantID),
		PolicyNamespace: config.ActorPolicyNamespace, SubjectID: authorization.SubjectID(config.ActorID)}
	source, err := store.Get(bounded, sourceScope)
	if err != nil {
		return out, organization.ErrForbidden
	}
	observed, actual, err := s.directoryImportSession(bounded, human)
	if err != nil || actual != b.UserID {
		return out, organization.ErrForbidden
	}
	token, err := session.ParseToken(human.Bearer.Token())
	if err != nil {
		return out, organization.ErrForbidden
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		return out, organization.ErrForbidden
	}
	lifecycle := s.config.Core.Lifecycle.Version == 1
	view, err := s.participant.repository.Read(bounded, organization.Query{Operation: organization.Get,
		TenantID: b.TenantID, ActorID: actual, OrganizationID: organization.ID(b.RecordID), Lifecycle: lifecycle})
	initial := strings.HasPrefix(b.CorrelationID, config.correlationPrefix()+"create-")
	if err != nil && (!errors.Is(err, organization.ErrForbidden) || !initial) {
		return out, err
	}
	owner := err == nil && view.Actor.Active && view.Actor.Role == organization.RoleOwner
	if !owner {
		if !initial {
			return out, organization.ErrForbidden
		}
		if err := s.authorizeDirectoryImportHuman(bounded, b, 0, organization.Create); err != nil {
			return out, err
		}
		view = organization.View{}
	}
	if err := s.authorizeDirectoryImportHuman(bounded, b, view.Organization.Version, directoryOrganizationImport); err != nil {
		return out, err
	}
	q := identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID,
		ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
	dc := authorization.DecisionContext{PolicyRevision: authorization.Revision(b.PolicyVersion), CorrelationID: b.CorrelationID,
		Request: authorization.Request{Subject: authorization.Subject{Kind: b.ActorKind, ID: authorization.SubjectID(b.ActorID)},
			Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)},
			Tenant: authorization.TenantID(b.TenantID), Environment: authorization.Environment{Time: s.config.Core.Clock.Now()}}}
	admission := &recoveryInput{binding: b, observed: observed, credential: credential,
		organization: view.Organization, member: view.Actor, lifecycle: lifecycle}
	check := func() error {
		if err := s.revalidateRecovery(bounded, admission); err != nil {
			return err
		}
		current, err := store.Get(bounded, sourceScope)
		if err != nil || current != source {
			return organization.ErrForbidden
		}
		return nil
	}
	if err := check(); err != nil {
		return out, err
	}
	receipt, err := s.config.Coordinator.RecoverFeatureCommand(bounded, q, dc)
	if e := check(); e != nil {
		return out, e
	}
	if receipt.Outcome != identity.CommitOutcomeInvalid && receipt.Binding != b {
		return out, organization.ErrUnavailable
	}
	if receipt.Outcome == identity.CommitOutcomeCommitted && !owner {
		return out, organization.ErrForbidden
	}
	return mutationResult(b, receipt), err
}
