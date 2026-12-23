//go:build integration

package postgres_test

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

type organizationHoldLegalPolicy struct {
	tenant, actor string
	allow         bool
	beforeReturn  func(authorization.DecisionContext)
}

func (p organizationHoldLegalPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if p.allow && string(c.Request.Tenant) == p.tenant && string(c.Request.Subject.ID) == p.actor && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Action == authorization.Action(organization.Update) && c.Request.Resource.Type == "organization.legal-hold" {
		outcome = authorization.Allow
	}
	if outcome == authorization.Allow && p.beforeReturn != nil {
		p.beforeReturn(c)
	}
	return authorization.Decision{Outcome: outcome, Revision: 1}, nil
}

// organizationHoldPrivacyAdmin is the configured privacy administrator. It is
// not a member of any test organization: hold authority is membership-free and tenant-bound.
const organizationHoldPrivacyAdmin = "outsider"

func organizationHoldNativeFixture(t *testing.T) *ownerFixture {
	t.Helper()
	return organizationHoldNativeFixtureBefore(t, nil)
}

// organizationHoldNativeFixtureBefore runs before against the schema that
// predates the hold migration, so it can create legacy rows.
func organizationHoldNativeFixtureBefore(t *testing.T, before func(*ownerFixture)) *ownerFixture {
	t.Helper()
	f := newOwnerFixture(t, true)
	if before != nil {
		before(f)
	}
	config, err := pgx.ParseConfig(f.dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Database = f.database
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("organization_hold_authority")
	if err != nil {
		t.Fatal(err)
	}
	history, err := (kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: f.history, Version: 320}, Version: 321}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	holds, err := (organizationpg.OrganizationHoldMigrationSource{AddVersion: 330, ValidateVersion: 331}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(append(history[len(f.history):], holds...)), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(f.ctx); err != nil {
		t.Fatal("selected original hold authority schema", err)
	}
	return f
}

func organizationHoldNativeOwner(t *testing.T, f *ownerFixture, allow bool) *organizationpg.OrganizationHoldService {
	t.Helper()
	tenant, actor := transferTenants["org-test-basic"], transferUser(organizationHoldPrivacyAdmin)
	return organizationHoldNativeOwnerWithPolicy(t, f, organizationHoldLegalPolicy{tenant: tenant, actor: actor, allow: allow})
}

func organizationHoldNativeOwnerWithPolicy(t *testing.T, f *ownerFixture, policy authorization.Service) *organizationpg.OrganizationHoldService {
	t.Helper()
	tenant, actor := transferTenants["org-test-basic"], transferUser(organizationHoldPrivacyAdmin)
	source, err := organizationpg.NewOrganizationHoldService(slugNativeOperationService(t, f.service), organization.OrganizationHoldConfig{Profile: organization.OrganizationHoldProfile{Version: 1, TenantID: identity.TenantID(tenant), ActorID: identity.UserID(actor), AuthorityID: "selected-legal-operator", PolicyVersion: 1}, Authorization: policy})
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func organizationHoldRequest(t *testing.T, auth organization.Authentication, record organization.OrganizationHoldRecord, change organization.OrganizationHoldChange, label string) organizationpg.OrganizationHoldOperationRequest {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("original-hold-" + label))
	if err != nil {
		t.Fatal(err)
	}
	return organizationpg.OrganizationHoldOperationRequest{Authentication: auth, IdempotencyKey: key, Expected: record, Change: change, Reason: "legal-retention", CorrelationID: "selected-hold"}
}

func readOrganizationHold(t *testing.T, f *ownerFixture, source *organizationpg.OrganizationHoldService) organization.OrganizationHoldObservation {
	t.Helper()
	got, err := source.Get(f.ctx, organization.OrganizationHoldReadRequest{Authentication: f.auth(transferTenants["org-test-basic"], organizationHoldPrivacyAdmin), OrganizationID: metadataOrganization, CorrelationID: "hold-read"})
	if err != nil {
		t.Fatal("selected current hold read", err)
	}
	return got
}

func requireOrganizationHoldEraseDenied(t *testing.T, f *ownerFixture) {
	t.Helper()
	_, err := f.pool.Raw().Exec(f.ctx, `DELETE FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, transferTenants["org-test-basic"], string(metadataOrganization))
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.ConstraintName != "organization_legal_hold_guard" {
		t.Fatal("held/unknown organization erase did not reach exact hold guard")
	}
}

func TestOrganizationHoldNativeSelectedAuthorityMonotonicReplay(t *testing.T) {
	f := organizationHoldNativeFixture(t)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	archive := lifecycleCommand(t, f, tenant, organization.Archive)
	commitRole(t, f.orgFixture, archive, nil)
	source := organizationHoldNativeOwner(t, f, true)
	var userStatus, userVersion string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT status,version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, tenant, transferUser("owner")).Scan(&userStatus, &userVersion); err != nil {
		t.Fatal(err)
	}
	initial := readOrganizationHold(t, f, source)
	if initial.Record.State != organization.OrganizationHoldUnknown || initial.Record.Version != 0 || initial.Lifecycle != organization.LifecycleArchived {
		t.Fatal("legacy organization inferred unheld")
	}
	requireOrganizationHoldEraseDenied(t, f)
	initialize := organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), initial.Record, organization.OrganizationHoldInitializeUnheld, "initialize-unheld")
	result, err := source.Change(f.ctx, initialize, "127.0.0.1")
	if err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted || result.Receipt.Feature == nil || result.Receipt.Feature.Operation != organization.OrganizationHoldOperation() {
		t.Fatal("exact selected hold initialization did not commit", err)
	}
	unheld := readOrganizationHold(t, f, source)
	if unheld.Record.State != organization.OrganizationHoldUnheld || unheld.Record.Version != 1 || unheld.Record.OrganizationVersion != initial.Record.OrganizationVersion+1 {
		t.Fatal("initialization did not establish exact first coupled authority")
	}
	place := organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), unheld.Record, organization.OrganizationHoldPlace, "place-retention")
	heldResult, err := source.Change(f.ctx, place, "127.0.0.1")
	if err != nil || heldResult.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selected place failed", err)
	}
	held := readOrganizationHold(t, f, source)
	if held.Record.State != organization.OrganizationHoldHeld || held.Record.Version != 2 || held.Record.OrganizationVersion != unheld.Record.OrganizationVersion+1 || !errors.Is(held.Record.RequireUnheld(unheld.Record), organization.ErrForbidden) {
		t.Fatal("placed hold left unheld authority")
	}
	requireOrganizationHoldEraseDenied(t, f)
	release := organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), held.Record, organization.OrganizationHoldRelease, "release-retention")
	releasedResult, err := source.Change(f.ctx, release, "127.0.0.1")
	if err != nil || releasedResult.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("selected release failed", err)
	}
	released := readOrganizationHold(t, f, source)
	if released.Record.State != organization.OrganizationHoldUnheld || released.Record.Version != 3 || released.Record.OrganizationVersion != unheld.Record.OrganizationVersion+2 || !errors.Is(released.Record.RequireUnheld(unheld.Record), organization.ErrConflict) {
		t.Fatal("release revived old unheld plan authority")
	}
	for _, original := range []struct {
		request organizationpg.OrganizationHoldOperationRequest
		result  organization.StoreResult
	}{{initialize, result}, {place, heldResult}, {release, releasedResult}} {
		got, err := organizationHoldNativeOwner(t, f, true).Change(f.ctx, original.request, "127.0.0.1")
		if err != nil || !reflect.DeepEqual(got, original.result) {
			t.Fatal("reconstructed original hold replay changed outcome or prepared fresh authority", err)
		}
	}
	// The root policy callback runs outside SQL locks. Complete two genuine
	// selected successor commands after the original's final preparation read,
	// before its Work. The saved authorized intent must remain stale even though
	// the current boolean returns to Unheld; no naked hold rows are fabricated.
	writeDecisions := 0
	policy := organizationHoldLegalPolicy{tenant: tenant, actor: transferUser(organizationHoldPrivacyAdmin), allow: true}
	policy.beforeReturn = func(c authorization.DecisionContext) {
		if !reflect.DeepEqual(c.Request.Resource.Attributes["organization.hold.change"], authorization.StringValue(strconv.FormatUint(uint64(organization.OrganizationHoldPlace), 10))) {
			return
		}
		writeDecisions++
		if writeDecisions != 2 {
			return
		}
		nested := organizationHoldNativeOwner(t, f, true)
		current := readOrganizationHold(t, f, nested)
		placed, err := nested.Change(f.ctx, organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), current.Record, organization.OrganizationHoldPlace, "window-place"), "127.0.0.1")
		if err != nil || placed.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine held successor in preparation window", err)
		}
		heldNow := readOrganizationHold(t, f, nested)
		restored, err := nested.Change(f.ctx, organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), heldNow.Record, organization.OrganizationHoldRelease, "window-release"), "127.0.0.1")
		if err != nil || restored.Receipt.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("genuine released successor in preparation window", err)
		}
	}
	stalePrepared := organizationHoldNativeOwnerWithPolicy(t, f, policy)
	if _, err := stalePrepared.Change(f.ctx, organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), released.Record, organization.OrganizationHoldPlace, "stale-prepared-after-release"), "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("release revived an already-authorized stale original intent", err)
	}
	currentAfterWindow := readOrganizationHold(t, f, source)
	if writeDecisions != 2 || currentAfterWindow.Record.Version != released.Record.Version+2 || currentAfterWindow.Record.OrganizationVersion != released.Record.OrganizationVersion+2 || currentAfterWindow.Record.State != organization.OrganizationHoldUnheld {
		t.Fatal("prepared intent changed genuine released successor")
	}
	released = currentAfterWindow
	stale := organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), unheld.Record, organization.OrganizationHoldPlace, "stale-after-release")
	if _, err := source.Change(f.ctx, stale, "127.0.0.1"); !errors.Is(err, organization.ErrConflict) {
		t.Fatal("old unheld generation became executable after release", err)
	}
	ordinary := organizationHoldNativeOwner(t, f, false)
	if _, err := ordinary.Get(f.ctx, organization.OrganizationHoldReadRequest{Authentication: f.auth(tenant, organizationHoldPrivacyAdmin), OrganizationID: metadataOrganization, CorrelationID: "ordinary"}); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("ordinary organization owner disclosed hold authority", err)
	}
	if _, err := ordinary.Change(f.ctx, organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), released.Record, organization.OrganizationHoldPlace, "ordinary-owner"), "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("ordinary update grant placed legal hold", err)
	}
	foreign := organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), released.Record, organization.OrganizationHoldPlace, "foreign-scope")
	foreign.Expected.TenantID = identity.TenantID(transferTenants["org-test-scope"])
	if _, err := source.Change(f.ctx, foreign, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("foreign tenant changed hold authority", err)
	}
	if current := readOrganizationHold(t, f, source); current != released {
		t.Fatal("replay or denial changed current authority")
	}
	var currentStatus, currentUserVersion string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT status,version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, tenant, transferUser("owner")).Scan(&currentStatus, &currentUserVersion); err != nil || currentStatus != userStatus || currentUserVersion != userVersion {
		t.Fatal("organization hold altered original identity state", err)
	}
	var rawCommands [][]byte
	for _, command := range []identity.CommandID{result.Receipt.Binding.CommandID, heldResult.Receipt.Binding.CommandID, releasedResult.Receipt.Binding.CommandID} {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
		if err != nil || len(raw) != 16 {
			t.Fatal("native original command encoding", err)
		}
		rawCommands = append(rawCommands, raw)
	}
	var effects, lifecycle, audits int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM organization.command_effects WHERE command_id IN ($1,$2,$3)),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id IN ($4,$5,$6)),(SELECT count(*) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.command_id IN ($4,$5,$6) AND a.action='identity.organization.update')`, string(result.Receipt.Binding.CommandID), string(heldResult.Receipt.Binding.CommandID), string(releasedResult.Receipt.Binding.CommandID), rawCommands[0], rawCommands[1], rawCommands[2]).Scan(&effects, &lifecycle, &audits); err != nil || effects != 3 || lifecycle != 3 || audits != 3 {
		t.Fatal("hold effects/outbox not exact original atomic commands", err)
	}
}

func TestOrganizationHoldNativeLateOutboxFailureRollsBack(t *testing.T) {
	f := organizationHoldNativeFixture(t)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	source := organizationHoldNativeOwner(t, f, true)
	before := readOrganizationHold(t, f, source)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION organization.reject_hold_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'controlled hold lifecycle rollback'; END $$; CREATE TRIGGER reject_hold_lifecycle BEFORE INSERT ON public.identity_outbox_bindings FOR EACH ROW EXECUTE FUNCTION organization.reject_hold_lifecycle()`); err != nil {
		t.Fatal(err)
	}
	r := organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), before.Record, organization.OrganizationHoldInitializeHeld, "late-outbox-rollback")
	result, err := source.Change(f.ctx, r, "127.0.0.1")
	if err == nil || result.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("late outbox failure reported successful hold")
	}
	if got := readOrganizationHold(t, f, source); got != before {
		t.Fatal("late outbox failure retained hold/organization successor")
	}
}

func organizationHoldState(t *testing.T, f *ownerFixture, tenant string) (string, string) {
	t.Helper()
	var state, version string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT CASE WHEN deletion_legal_hold IS NULL THEN 'unknown' WHEN deletion_legal_hold THEN 'held' ELSE 'unheld' END,coalesce(deletion_legal_hold_version::text,'0') FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, tenant, string(metadataOrganization)).Scan(&state, &version); err != nil {
		t.Fatal("read raw hold state", err)
	}
	return state, version
}

func TestOrganizationHoldMigrationKeepsLegacyRowsUnknownWithoutRewrite(t *testing.T) {
	tenant, other := transferTenants["org-test-basic"], transferTenants["org-test-scope"]
	var storage string
	f := organizationHoldNativeFixtureBefore(t, func(f *ownerFixture) {
		f.create(t, tenant)
		f.create(t, other)
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pg_relation_filenode('organization.organizations')::text`).Scan(&storage); err != nil {
			t.Fatal(err)
		}
	})
	var after string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT pg_relation_filenode('organization.organizations')::text`).Scan(&after); err != nil || after != storage {
		t.Fatal("the hold migration rewrote the organizations table", err)
	}
	for _, scope := range []string{tenant, other} {
		if state, version := organizationHoldState(t, f, scope); state != "unknown" || version != "0" {
			t.Fatal("a legacy organization was inferred unheld", scope, state, version)
		}
	}
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Archive), nil)
	source := organizationHoldNativeOwner(t, f, true)
	initial := readOrganizationHold(t, f, source)
	request := organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), initial.Record, organization.OrganizationHoldInitializeUnheld, "initialize-selected")
	first, err := source.Change(f.ctx, request, "127.0.0.1")
	if err != nil || first.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("initialize the selected organization", err)
	}
	if again, err := organizationHoldNativeOwner(t, f, true).Change(f.ctx, request, "127.0.0.1"); err != nil || !reflect.DeepEqual(again, first) {
		t.Fatal("a repeated initialization changed its receipt", err)
	}
	if state, version := organizationHoldState(t, f, tenant); state != "unheld" || version != "1" {
		t.Fatal("initialization did not establish unheld version 1", state, version)
	}
	if state, version := organizationHoldState(t, f, other); state != "unknown" || version != "0" {
		t.Fatal("initialization changed another organization", state, version)
	}
}

// Deletion's locked read holds the organization row; no hold change can
// commit until that Work ends.
func TestOrganizationHoldNoChangeCommitsWhileDeletionRowLockHeld(t *testing.T) {
	f := organizationHoldNativeFixture(t)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Archive), nil)
	source := organizationHoldNativeOwner(t, f, true)
	initial := readOrganizationHold(t, f, source)
	if _, err := source.Change(f.ctx, organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), initial.Record, organization.OrganizationHoldInitializeUnheld, "lock-initialize"), "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	unheld := readOrganizationHold(t, f, source)
	// Hold the organization row lock as deletion's locked read does.
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var held bool
	if err = tx.QueryRow(f.ctx, `SELECT coalesce(deletion_legal_hold,true) FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2 FOR UPDATE`, tenant, string(metadataOrganization)).Scan(&held); err != nil || held {
		t.Fatal("locked read did not observe the unheld record", err)
	}
	done := make(chan error, 1)
	go func() {
		result, err := organizationHoldNativeOwner(t, f, true).Change(f.ctx, organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), unheld.Record, organization.OrganizationHoldPlace, "lock-place"), "127.0.0.1")
		if err == nil && result.Receipt.Outcome != identity.CommitOutcomeCommitted {
			err = errors.New("place did not commit")
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatal("a hold change committed while the locked read held the row", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal("the hold change did not proceed after the lock was released", err)
	}
	if state, _ := organizationHoldState(t, f, tenant); state != "held" {
		t.Fatal("the serialized place did not take effect", state)
	}
}

func TestOrganizationHoldConcurrentChangesSerialize(t *testing.T) {
	f := organizationHoldNativeFixture(t)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Archive), nil)
	source := organizationHoldNativeOwner(t, f, true)
	initial := readOrganizationHold(t, f, source)
	if _, err := source.Change(f.ctx, organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), initial.Record, organization.OrganizationHoldInitializeUnheld, "race-initialize"), "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	unheld := readOrganizationHold(t, f, source)
	results := make(chan error, 2)
	for _, label := range []string{"race-place-a", "race-place-b"} {
		go func() {
			result, err := organizationHoldNativeOwner(t, f, true).Change(f.ctx, organizationHoldRequest(t, f.auth(tenant, organizationHoldPrivacyAdmin), unheld.Record, organization.OrganizationHoldPlace, label), "127.0.0.1")
			if err == nil && result.Receipt.Outcome != identity.CommitOutcomeCommitted {
				err = organization.ErrConflict
			}
			results <- err
		}()
	}
	committed, conflicts := 0, 0
	for range 2 {
		switch err := <-results; {
		case err == nil:
			committed++
		case errors.Is(err, organization.ErrConflict):
			conflicts++
		default:
			t.Fatal("a concurrent place failed for another reason", err)
		}
	}
	if committed != 1 || conflicts != 1 {
		t.Fatal("concurrent places did not serialize to one commit", committed, conflicts)
	}
	if state, version := organizationHoldState(t, f, tenant); state != "held" || version != "2" {
		t.Fatal("concurrent places left an unexpected hold record", state, version)
	}
}

func TestOrganizationHoldGuardRefusesBulkErasureAndPreInitializedInserts(t *testing.T) {
	f := organizationHoldNativeFixture(t)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	for name, statement := range map[string]string{
		"truncate":         `TRUNCATE organization.organizations CASCADE`,
		"insert unheld":    `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,deletion_legal_hold,deletion_legal_hold_version) VALUES('` + tenant + `','raw-unheld','raw-unheld','raw','archived',1,1,1,false,1)`,
		"insert held":      `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,deletion_legal_hold,deletion_legal_hold_version) VALUES('` + tenant + `','raw-held','raw-held','raw','archived',1,1,1,true,1)`,
		"insert half-open": `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,deletion_legal_hold_version) VALUES('` + tenant + `','raw-half','raw-half','raw','archived',1,1,1,1)`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, statement)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.ConstraintName != "organization_legal_hold_guard" {
			t.Fatal("the hold guard did not refuse", name, err)
		}
	}
	if state, version := organizationHoldState(t, f, tenant); state != "unknown" || version != "0" {
		t.Fatal("a refused statement changed the organization", state, version)
	}
}

func TestOrganizationHoldRefusesActorsOtherThanTheProfileActor(t *testing.T) {
	f := organizationHoldNativeFixture(t)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	f.add(t, tenant, "second", organization.RoleOwner, 1)
	f.add(t, tenant, "member", organization.RoleMember, 2)
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Archive), nil)
	initial := readOrganizationHold(t, f, organizationHoldNativeOwner(t, f, true))
	for _, actor := range []string{"owner", "second", "member"} {
		// The policy allows this actor; only the configured privacy
		// administrator may control the hold, never the organization's own
		// owners or members.
		source := organizationHoldNativeOwnerWithPolicy(t, f, organizationHoldLegalPolicy{tenant: tenant, actor: transferUser(actor), allow: true})
		request := organizationHoldRequest(t, f.auth(tenant, actor), initial.Record, organization.OrganizationHoldInitializeUnheld, "other-actor-"+actor)
		if _, err := source.Change(f.ctx, request, "127.0.0.1"); !errors.Is(err, organization.ErrForbidden) {
			t.Fatal("an actor other than the profile actor changed the hold", actor, err)
		}
	}
	if state, version := organizationHoldState(t, f, tenant); state != "unknown" || version != "0" {
		t.Fatal("a refused actor changed the hold", state, version)
	}
}
