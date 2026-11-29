//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5/pgtype"
)

func TestProviderRoleProjectionPostgres(t *testing.T) {
	f := newOrgFixture(t, organizationpg.DynamicRoleMigrationSource{Version: 305},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 306},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 307})
	f.dynamicRoles = customRoleConfig()
	f.compose(t)
	const tenant = "org-test-basic"
	f.create(t, tenant)
	f.add(t, tenant, "member", organization.RoleMember, 1)
	commitRole(t, f, prepareRole(t, f, 2), nil)
	writer := dynamicRoleRequest(t, f, 3)
	writer.RoleID, writer.Name = "writer", "Writer"
	writer.Statements[0].PermissionID = "document-write"
	p, err := f.service.PrepareCreateDynamicRole(f.ctx, writer, "127.0.0.1")
	commitRole(t, f, p, err)
	p, err = f.service.PrepareAssignDynamicRole(f.ctx, roleBindingRequest(t, f, 4), "127.0.0.1")
	commitRole(t, f, p, err)
	seedProviderRoleGrant(t, f, "provider-a", []string{"writer"})

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(map[string][]byte{"projection-test": key})
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	store := &providerRoleProjectionTransport{entries: make(map[[32]byte][]byte)}
	repo, err := organizationpg.NewRepositoryWithProviderRoleProjection(f.pool, organizationpg.Config{MaximumDuration: time.Second}, organizationpg.ProviderRoleProjectionConfig{
		TenantID: tenant, OrganizationID: metadataOrganization, Store: store, Envelope: crypto, KeyReference: "projection-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	query := organization.Query{Operation: organization.CheckPermission, TenantID: tenant, OrganizationID: metadataOrganization, ActorID: "member", Limit: 10}
	want := []organization.DynamicRole{
		{ID: "reader", OrganizationID: metadataOrganization, TenantID: tenant, Name: "Reader", Version: 1, Statements: []organization.RoleStatement{{PermissionID: "document-read", ResourceID: "one", Effect: authorization.Allow}}},
		{ID: "writer", OrganizationID: metadataOrganization, TenantID: tenant, Name: "Writer", Version: 1, Statements: []organization.RoleStatement{{PermissionID: "document-write", ResourceID: "one", Effect: authorization.Allow}}},
	}
	read := func(wantRoles []organization.DynamicRole) {
		t.Helper()
		ctx, cancel := context.WithTimeout(f.ctx, time.Second)
		defer cancel()
		got, err := repo.Read(ctx, query)
		if err != nil || !reflect.DeepEqual(got.DynamicRoles, wantRoles) || got.NextRoleCursor != "" {
			t.Fatalf("complete current permission roles: got %+v, want %+v, err=%v", got.DynamicRoles, wantRoles, err)
		}
	}
	read(want)
	if store.writes != 1 || len(store.entries) != 1 {
		t.Fatal("first native read did not fill one complete projection")
	}
	var originalWire []byte
	for _, wire := range store.entries {
		originalWire = bytes.Clone(wire)
	}
	if len(originalWire) == 0 || bytes.Contains(originalWire, []byte("document-read")) || bytes.Contains(originalWire, []byte("document-write")) {
		t.Fatal("projection transport received empty or plaintext role statements")
	}
	read(want)
	if store.hits != 1 || store.writes != 1 {
		t.Fatal("unchanged permission read did not reuse the complete projection")
	}

	corrupt := bytes.Clone(originalWire)
	corrupt[len(corrupt)-1] ^= 1
	for _, wire := range [][]byte{[]byte(`[{"ID":"forged","Statements":[{"Effect":1}]}]`), corrupt} {
		for key := range store.entries {
			store.entries[key] = bytes.Clone(wire)
		}
		read(want)
	}

	misses := store.misses
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE organization.provider_role_sources SET generation=2,active=false WHERE tenant_id=$1 AND organization_id=$2 AND provider_id='provider-a'`, tenant, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	read(want[:1])
	if store.misses <= misses {
		t.Fatal("changed provider source reused an earlier authority projection")
	}

	seedProviderRoleGrant(t, f, "provider-b", []string{"writer"})
	misses = store.misses
	metadata, err := repo.Read(f.ctx, organization.Query{Operation: organization.Get, TenantID: tenant, OrganizationID: metadataOrganization, ActorID: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	updated := dynamicRoleRequest(t, f, metadata.Organization.Version)
	updated.RoleVersion = 1
	updated.Statements[0].Effect = authorization.Deny
	p, err = f.service.PrepareUpdateDynamicRole(f.ctx, updated, "127.0.0.1")
	commitRole(t, f, p, err)
	current := want[0]
	current.Version = 2
	current.Statements = []organization.RoleStatement{{PermissionID: "document-read", ResourceID: "one", Effect: authorization.Deny}}
	read([]organization.DynamicRole{current, want[1]})
	if store.misses <= misses {
		t.Fatal("changed organization and role version reused earlier role statements")
	}

	hits, writes := store.hits, store.writes
	if got, err := repo.Read(f.ctx, query); err != nil || !reflect.DeepEqual(got.DynamicRoles, []organization.DynamicRole{current, want[1]}) {
		t.Fatalf("permission read beyond the projection lifetime must use PostgreSQL: %+v, %v", got.DynamicRoles, err)
	}
	if store.hits != hits || store.writes != writes {
		t.Error("a caller deadline beyond the projection lifetime must bypass both projection reads and fills")
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ALTER TABLE organization.provider_role_sources DISABLE TRIGGER organization_provider_role_source_policy`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `SELECT organization.project_provider_role_source($1,$2,'provider-b',2,2,false)`, tenant, string(metadataOrganization)); err != nil {
		t.Fatal(err)
	}
	read([]organization.DynamicRole{current})
	if store.hits != hits || store.writes != writes {
		t.Fatal("disabled epoch maintenance must bypass both projection reads and fills")
	}
}

// Catalog cost depends on the installed schema, not tenant data volume. These
// warm, serial samples measure only the incremental guard, not permission reads
// or production contention, and exclude setup and connection acquisition.
func TestProviderRoleProjectionGuardNativeQueryPlan(t *testing.T) {
	f := newOrgFixture(t, organizationpg.DynamicRoleMigrationSource{Version: 305},
		organizationpg.ProviderRoleGrantMigrationSource{Version: 306},
		organizationpg.ProviderRoleSourceProjectionMigrationSource{Version: 307})
	connection, err := f.pool.Raw().Acquire(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Release()
	query := organizationpg.ProviderRoleProjectionGuardPlanSQL()
	description, err := connection.Conn().Prepare(f.ctx, "provider_role_projection_guard", query)
	if err != nil {
		t.Fatal("describe actual guard SQL", err)
	}
	if len(description.ParamOIDs) != 0 || len(description.Fields) != 1 || description.Fields[0].DataTypeOID != pgtype.BoolOID {
		t.Fatalf("guard must have no bindings and return one boolean: %+v", description)
	}
	var engine, indexes string
	var triggers, sourceTriggers int64
	if err := connection.QueryRow(f.ctx, `SELECT version(),
(SELECT count(*) FROM pg_catalog.pg_trigger),
(SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid=pg_catalog.to_regclass('organization.provider_role_sources')),
(SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_catalog.pg_indexes WHERE schemaname='pg_catalog' AND tablename='pg_trigger')`).Scan(&engine, &triggers, &sourceTriggers, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("isolated %s; pg_trigger rows=%d, provider_role_sources triggers=%d; actual pgx parameter OIDs=%v (no bindings), result OID=%d (boolean); SQL=%s; catalog indexes=%s", engine, triggers, sourceTriggers, description.ParamOIDs, description.Fields[0].DataTypeOID, query, indexes)
	for _, tc := range []struct {
		name string
		want bool
	}{{"enabled", true}, {"disabled", false}} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.want {
				if _, err := connection.Exec(f.ctx, `ALTER TABLE organization.provider_role_sources DISABLE TRIGGER organization_provider_role_source_policy`); err != nil {
					t.Fatal(err)
				}
			}
			var got bool
			if err := connection.QueryRow(f.ctx, query).Scan(&got); err != nil || got != tc.want {
				t.Fatalf("actual guard result=%t, want %t, err=%v", got, tc.want, err)
			}
			var wire []byte
			if err := connection.QueryRow(f.ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+query).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var report []struct {
				Plan directoryMembershipPlan
				MS   float64 `json:"Execution Time"`
			}
			if err := json.Unmarshal(wire, &report); err != nil || len(report) != 1 {
				t.Fatal("decode actual guard plan", err)
			}
			plan := report[0].Plan
			if plan.Rows != 1 || plan.Loops != 1 {
				t.Fatalf("guard must return one scalar row: %s", wire)
			}
			samples := make([]time.Duration, 0, 7)
			for range 7 {
				started := time.Now()
				err := connection.QueryRow(f.ctx, query).Scan(&got)
				samples = append(samples, time.Since(started))
				if err != nil || got != tc.want {
					t.Fatalf("warm guard result=%t, want %t, err=%v", got, tc.want, err)
				}
			}
			slices.Sort(samples)
			t.Logf("returned=%t; examined=%.0f shared-buffers=%d server=%.3fms; seven warm native parameterless round trips p50=%s max=%s; transfer/decoding included, acquisition/EXPLAIN excluded; plan=%s", got, plan.examined(), plan.Hits+plan.Reads, report[0].MS, samples[3], samples[6], wire)
		})
	}
}

// This untrusted transport implements only the scoped candidate primitive;
// native PostgreSQL remains the authority, and the real envelope owns authenticity.
type providerRoleProjectionTransport struct {
	mu      sync.Mutex
	epoch   uint64
	entries map[[32]byte][]byte
	hits    int
	misses  int
	writes  int
}

func (s *providerRoleProjectionTransport) Advance(ctx context.Context, epoch uint64) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch > s.epoch {
		s.epoch = epoch
		s.entries = make(map[[32]byte][]byte)
	}
	return s.epoch, nil
}

func (s *providerRoleProjectionTransport) Read(ctx context.Context, key [32]byte, epoch uint64) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	wire, found := s.entries[key]
	if !found || epoch != s.epoch {
		s.misses++
		return nil, false, nil
	}
	s.hits++
	return bytes.Clone(wire), true, nil
}

func (s *providerRoleProjectionTransport) Write(ctx context.Context, key [32]byte, epoch uint64, wire []byte, ttl time.Duration) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if epoch != s.epoch || ttl <= 0 {
		return false, nil
	}
	s.entries[key] = bytes.Clone(wire)
	s.writes++
	return true, nil
}
