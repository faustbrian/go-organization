//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-organization/postgres/credentialauthority"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func installCredentialAuthority(t *testing.T, f *orgFixture) {
	t.Helper()
	additional, err := (organizationpg.CredentialAuthorityMigrationSource{Version: 12000}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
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
	runner, err := migrations.NewRunner(append(append(migrationList(nil), f.history...), additional...), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(f.ctx); err != nil {
		t.Fatal("populated credential authority migration", err)
	}
	if _, err = runner.Up(f.ctx); err != nil {
		t.Fatal("credential authority migration replay", err)
	}
}

func TestCredentialAuthorityPostgresOwnerSurvivesCreatorRemoval(t *testing.T) {
	f := newOrgFixture(t)
	const tenant = "org-test-basic"
	f.create(t, tenant)
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	reader, ok := any(repository).(organization.CredentialAuthorityReader)
	if !ok {
		t.Fatal("native repository lacks owner-only authority")
	}
	q := organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization}
	if o, err := reader.ObserveCredentialAuthority(f.ctx, q); err == nil || o != (organization.CredentialAuthorityObservation{}) {
		t.Fatal("missing optional migration returned positive facts", err)
	}
	installCredentialAuthority(t, f)
	before, err := reader.ObserveCredentialAuthority(f.ctx, q)
	if err != nil || before.Version != 1 || before.CredentialVersion != 1 || before.Actor != (organization.Member{}) || before.Validate(q, time.Now()) != nil {
		t.Fatal("owner-only observation", err)
	}
	f.add(t, tenant, "second", organization.RoleOwner, 1)
	actorQuery := q
	actorQuery.ActorID = "owner"
	member, err := reader.ObserveCredentialAuthority(f.ctx, actorQuery)
	if err != nil || member.Actor.UserID != "owner" || !member.Actor.Active || member.Version != 2 || member.CredentialVersion != 1 {
		t.Fatal("actual current member", err)
	}
	changeRole, err := f.service.PrepareUpdateMember(f.ctx, organization.MemberRequest{Authentication: f.auth(tenant, "second"), CommandID: commandID(t), OrganizationID: metadataOrganization, UserID: "owner", Role: organization.RoleAdministrator, OrganizationVersion: 2, MemberVersion: 1, CorrelationID: "credential-creator-role"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, changeRole); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual member role transition", err)
	}
	member, err = reader.ObserveCredentialAuthority(f.ctx, actorQuery)
	if err != nil || member.Version != 3 || member.CredentialVersion != 1 || member.Actor.Version != 2 || member.Actor.Role != organization.RoleAdministrator {
		t.Fatal("role transition changed independent credential authority", err)
	}
	remove, err := f.service.PrepareRemoveMember(f.ctx, organization.MemberRequest{Authentication: f.auth(tenant, "second"), CommandID: commandID(t), OrganizationID: metadataOrganization, UserID: "owner", OrganizationVersion: 3, MemberVersion: 2, CorrelationID: "credential-creator-removal"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if result, err := f.service.Execute(f.ctx, remove); err != nil || result.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual creator removal", err)
	}
	after, err := reader.ObserveCredentialAuthority(f.ctx, q)
	if err != nil || after.Version != 4 || after.CredentialVersion != before.CredentialVersion || after.Actor != (organization.Member{}) {
		t.Fatal("creator removal revoked independent owner authority", err)
	}
	if o, err := reader.ObserveCredentialAuthority(f.ctx, actorQuery); !errors.Is(err, organization.ErrForbidden) || o != (organization.CredentialAuthorityObservation{}) {
		t.Fatal("removed creator retained authority", err)
	}
	if _, err := repository.Read(f.ctx, organization.Query{Operation: organization.Get, TenantID: tenant, OrganizationID: metadataOrganization, ActorID: "owner"}); !errors.Is(err, organization.ErrForbidden) {
		t.Fatal("existing member-only read changed", err)
	}
	actorQuery.ActorID = "second"
	if o, err := reader.ObserveCredentialAuthority(f.ctx, actorQuery); err != nil || o.Actor.UserID != "second" || o.Validate(actorQuery, time.Now()) != nil {
		t.Fatal("remaining actual member denied", err)
	}
	for _, invalid := range []organization.CredentialAuthorityQuery{{TenantID: "other", OrganizationID: q.OrganizationID}, {TenantID: tenant, OrganizationID: "absent"}, {TenantID: tenant, OrganizationID: q.OrganizationID, ActorID: "outsider"}, {}} {
		if o, err := reader.ObserveCredentialAuthority(f.ctx, invalid); err == nil || o != (organization.CredentialAuthorityObservation{}) {
			t.Fatal("invalid authority disclosed facts", err)
		}
	}
	cancelled, cancel := context.WithCancel(f.ctx)
	cancel()
	if o, err := reader.ObserveCredentialAuthority(cancelled, q); !errors.Is(err, context.Canceled) || o != (organization.CredentialAuthorityObservation{}) {
		t.Fatal("cancelled observation disclosed facts", err)
	}
	scope, err := organizationpg.OrganizationAuthorityScope(q.TenantID, q.OrganizationID, "second")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = authority.AdvanceAuthority(f.ctx, f.pool.Raw(), scope, 1, time.Second); err != nil {
		t.Fatal(err)
	}
	if o, err := reader.ObserveCredentialAuthority(f.ctx, actorQuery); !errors.Is(err, organization.ErrForbidden) || o != (organization.CredentialAuthorityObservation{}) {
		t.Fatal("stale scoped authorization disclosed member facts", err)
	}
}

func TestCredentialAuthorityNativeArchiveRestoreKeepsRevocation(t *testing.T) {
	f := newOwnerFixture(t, true)
	tenant := transferTenants["org-test-basic"]
	f.create(t, tenant)
	installCredentialAuthority(t, f.orgFixture)
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	reader := any(repository).(organization.CredentialAuthorityReader)
	q := organization.CredentialAuthorityQuery{TenantID: identity.TenantID(tenant), OrganizationID: metadataOrganization}
	before, err := reader.ObserveCredentialAuthority(f.ctx, q)
	if err != nil || before.CredentialVersion != 1 {
		t.Fatal("initial native owner", err)
	}
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Archive), nil)
	if o, err := reader.ObserveCredentialAuthority(f.ctx, q); !errors.Is(err, organization.ErrForbidden) || o != (organization.CredentialAuthorityObservation{}) {
		t.Fatal("native archive retained owner authority", err)
	}
	commitRole(t, f.orgFixture, lifecycleCommand(t, f, tenant, organization.Restore), nil)
	after, err := reader.ObserveCredentialAuthority(f.ctx, q)
	if err != nil || after.CredentialVersion != 2 || after.Version != 3 {
		t.Fatal("native restoration revived prior key epoch", err)
	}
}

func TestCredentialAuthorityMixedOldWritersCannotRewindEpoch(t *testing.T) {
	f := newOrgFixture(t)
	f.create(t, "org-test-basic")
	installCredentialAuthority(t, f)
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	reader := any(repository).(organization.CredentialAuthorityReader)
	q := organization.CredentialAuthorityQuery{TenantID: "org-test-basic", OrganizationID: metadataOrganization}
	for _, step := range []struct {
		state string
		epoch string
	}{{"archived", "2"}, {"active", "2"}, {"archived", "3"}, {"archived", "3"}, {"deleted", "4"}} {
		// This is the pre-extension lifecycle writer's shape: it knows only state
		// and aggregate version and never supplies the credential epoch.
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state=$3,version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, string(q.TenantID), string(q.OrganizationID), step.state); err != nil {
			t.Fatal("old lifecycle writer", err)
		}
		var epoch string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT credential_version::text FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, string(q.TenantID), string(q.OrganizationID)).Scan(&epoch); err != nil || epoch != step.epoch {
			t.Fatal("terminal transition epoch", step.state, epoch, err)
		}
		o, err := reader.ObserveCredentialAuthority(f.ctx, q)
		if step.state == "active" {
			if err != nil || o.CredentialVersion != 2 {
				t.Fatal("restore rewound independent key epoch", err)
			}
		} else if !errors.Is(err, organization.ErrForbidden) || o != (organization.CredentialAuthorityObservation{}) {
			t.Fatal("inactive owner disclosed authority", err)
		}
	}
	for _, value := range []string{"1", "5"} {
		_, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET credential_version=$3::numeric WHERE tenant_id=$1 AND organization_id=$2`, string(q.TenantID), string(q.OrganizationID), value)
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "organization_credential_epoch_transition" {
			t.Fatal("manual epoch rewrite accepted or wrong error", err)
		}
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count,credential_version) VALUES('org-test-basic','source-epoch','source-epoch','Imported','active',1,1,1,18446744073709551615)`); err != nil {
		t.Fatal("valid source epoch rejected", err)
	}
	_, err = f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state='archived',version=version+1 WHERE tenant_id='org-test-basic' AND organization_id='source-epoch'`)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "22003" {
		t.Fatal("credential epoch overflow not rejected", err)
	}
	var state, epoch string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT state,credential_version::text FROM organization.organizations WHERE tenant_id='org-test-basic' AND organization_id='source-epoch'`).Scan(&state, &epoch); err != nil || state != "active" || epoch != "18446744073709551615" {
		t.Fatal("overflow partially changed owner", err)
	}
}

type offsetClock time.Duration

func (c offsetClock) Now() time.Time { return time.Now().Add(time.Duration(c)) }

// An application clock that trails the database must still accept the
// observations it requests: the repository stamps them with that clock.
func TestCredentialAuthorityObservationUsesConfiguredClock(t *testing.T) {
	f := newOrgFixture(t)
	const tenant = "org-test-basic"
	f.create(t, tenant)
	installCredentialAuthority(t, f)
	q := organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization}
	for _, lag := range []time.Duration{100 * time.Millisecond, time.Hour} {
		app := offsetClock(-lag)
		repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: app})
		if err != nil {
			t.Fatal(err)
		}
		before := app.Now()
		o, err := repository.ObserveCredentialAuthority(f.ctx, q)
		after := app.Now()
		if err != nil {
			t.Fatal("observation with trailing application clock", lag, err)
		}
		if o.ReadStartedAt.Before(before) || o.VerifiedAt.After(after) || !o.ValidUntil.Equal(o.ReadStartedAt.Add(20*time.Second)) {
			t.Fatal("observation not stamped by the application clock", lag, before, o.ReadStartedAt, o.VerifiedAt, after)
		}
		if err := o.Validate(q, app.Now()); err != nil {
			t.Fatal("application clock refused its own observation", lag, err)
		}
	}
	defaulted, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	o, err := defaulted.ObserveCredentialAuthority(f.ctx, q)
	if err != nil || o.ReadStartedAt.Before(before) || o.VerifiedAt.After(time.Now()) || o.Validate(q, time.Now()) != nil {
		t.Fatal("nil clock did not select the system clock", err)
	}
}

type frozenClock time.Time

func (c frozenClock) Now() time.Time { return time.Time(c) }

// stepClock returns its first time once, then jumps to its second.
type stepClock struct {
	first, then time.Time
	calls       atomic.Int64
}

func (c *stepClock) Now() time.Time {
	if c.calls.Add(1) == 1 {
		return c.first
	}
	return c.then
}

// The database fence judges only the stamps the application clock wrote, so
// the observation refuses a clock that leads database time by more than the
// permitted stamp lead. Otherwise a clock that leads and then stops would keep
// an observation valid for as long as it leads.
func TestCredentialAuthorityObservationRefusesClockLeadingDatabase(t *testing.T) {
	f := newOrgFixture(t)
	const tenant = "org-test-basic"
	f.create(t, tenant)
	installCredentialAuthority(t, f)
	q := organization.CredentialAuthorityQuery{TenantID: tenant, OrganizationID: metadataOrganization}
	observe := func(c clock.Clock) (organization.CredentialAuthorityObservation, error) {
		t.Helper()
		repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second, Clock: c})
		if err != nil {
			t.Fatal(err)
		}
		return repository.ObserveCredentialAuthority(f.ctx, q)
	}
	now := time.Now()
	for name, c := range map[string]clock.Clock{
		"frozen one hour ahead":  frozenClock(now.Add(time.Hour)),
		"running one hour ahead": offsetClock(time.Hour),
		// Within ValidUntil, so only the VerifiedAt lead check can refuse it.
		"verified ten seconds ahead":   &stepClock{first: now, then: now.Add(10 * time.Second)},
		"running thirty seconds ahead": offsetClock(30 * time.Second),
	} {
		if o, err := observe(c); !errors.Is(err, organization.ErrForbidden) || o != (organization.CredentialAuthorityObservation{}) {
			t.Fatal("leading clock observation accepted:", name, err)
		}
	}
	app := offsetClock(100 * time.Millisecond)
	o, err := observe(app)
	if err != nil || o.Validate(q, app.Now()) != nil {
		t.Fatal("clock 100ms ahead of the database was refused", err)
	}
}

// The credential epoch is observable in every lifecycle state: archive and
// deletion advance it, restore keeps it, and a missing organization denies.
// The active-only authority observation cannot see a retired organization.
func TestCredentialEpochObservesEveryLifecycleState(t *testing.T) {
	f := newOrgFixture(t)
	f.create(t, "org-test-basic")
	installCredentialAuthority(t, f)
	repository, err := organizationpg.NewRepository(f.pool, organizationpg.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	epochs := repository.CredentialAuthority()
	tenant := identity.TenantID("org-test-basic")
	for _, step := range []struct {
		state   organization.LifecycleState
		epoch   uint64
		retired bool
	}{{organization.LifecycleActive, 1, false}, {organization.LifecycleArchived, 2, true}, {organization.LifecycleActive, 2, false}, {"deleted", 3, true}} {
		if step.epoch > 1 {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.organizations SET state=$3,version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, string(tenant), string(metadataOrganization), string(step.state)); err != nil {
				t.Fatal("lifecycle writer", err)
			}
		}
		e, err := epochs.ObserveCredentialEpoch(f.ctx, tenant, metadataOrganization)
		if err != nil || e.State != step.state || e.CredentialVersion != step.epoch || e.Retired() != step.retired || e.TenantID != tenant || e.OrganizationID != metadataOrganization || e.Version == 0 {
			t.Fatalf("credential epoch in state %s: %+v err=%v", step.state, e, err)
		}
	}
	if e, err := epochs.ObserveCredentialEpoch(f.ctx, tenant, "absent-organization"); !errors.Is(err, organization.ErrForbidden) || e != (credentialauthority.CredentialEpoch{}) {
		t.Fatal("absent organization disclosed an epoch", err)
	}
	if e, err := epochs.ObserveCredentialEpoch(f.ctx, "other-tenant", metadataOrganization); !errors.Is(err, organization.ErrForbidden) || e != (credentialauthority.CredentialEpoch{}) {
		t.Fatal("another tenant observed the organization's epoch", err)
	}
}
