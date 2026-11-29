package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const (
	providerRoleProjectionProfile = "organization.effective-role.direct-provider.v1"
	providerRoleProjectionMaxAge  = 20 * time.Second
	providerRoleProjectionBudget  = 50 * time.Millisecond
	providerRoleProjectionMaxWire = 1 << 20
)

// ProviderRoleProjectionStore is an explicitly scoped transport for opaque role
// snapshots. Advance is monotonic; Read and Write must require exact epoch
// equality. Read returns caller-owned bytes and Write must copy bytes it retains.
// No store response is itself evidence of an authorization decision.
type ProviderRoleProjectionStore interface {
	Advance(context.Context, uint64) (uint64, error)
	Read(context.Context, [32]byte, uint64) ([]byte, bool, error)
	Write(context.Context, [32]byte, uint64, []byte, time.Duration) (bool, error)
}

// ProviderRoleProjectionConfig selects one exact tenant and organization. The
// caller must bind Store to that same deployment, tenant, organization and
// profile; Envelope and KeyReference authenticate values from that transport.
// The caller retains all resources and supplies concurrency-safe dependencies.
type ProviderRoleProjectionConfig struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	Store          ProviderRoleProjectionStore
	Envelope       *envelope.Service
	KeyReference   string
}

// NewRepositoryWithProviderRoleProjection selects provider grants and an
// optional transport for their complete, current direct+provider role views.
// No Allow or Deny decision is cached. The primary organization, membership and
// authorization reads stay mandatory, and other read profiles remain uncached.
func NewRepositoryWithProviderRoleProjection(pool *database.Pool, config Config, projection ProviderRoleProjectionConfig) (*Repository, error) {
	if !scope(string(projection.TenantID)) || !scope(string(projection.OrganizationID)) || projection.Store == nil || projection.Envelope == nil ||
		projection.KeyReference == "" || len(projection.KeyReference) > 128 || strings.TrimSpace(projection.KeyReference) != projection.KeyReference {
		return nil, organization.ErrInvalidInput
	}
	r, err := NewRepositoryWithProviderRoleGrants(pool, config)
	if err != nil {
		return nil, err
	}
	r.roleProjection = &projection
	return r, nil
}

// Without this deferred epoch advance, an unchanged organization version
// cannot fence the retirement of a formerly eligible provider role source.
const providerRoleProjectionGuardSQL = `SELECT
 pg_catalog.current_setting('session_replication_role') = 'origin'
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t
 WHERE t.tgrelid=pg_catalog.to_regclass('organization.provider_role_sources')
 AND t.tgname='organization_provider_role_source_policy' AND NOT t.tgisinternal
 AND t.tgenabled='O' AND t.tgtype=17 AND t.tgdeferrable AND t.tginitdeferred
 AND t.tgfoid=pg_catalog.to_regprocedure('organization.invalidate_provider_role_source_policy()'))`

func (r *Repository) providerRoleProjectionAvailable(ctx context.Context) bool {
	bounded, cancel := context.WithTimeout(ctx, providerRoleProjectionBudget)
	defer cancel()
	var enabled bool
	return r.pool.Raw().QueryRow(bounded, providerRoleProjectionGuardSQL).Scan(&enabled) == nil && enabled
}

func (p *ProviderRoleProjectionConfig) selectKey(q organization.Query, v organization.View) ([32]byte, bool) {
	if p == nil || q.TenantID != p.TenantID || q.OrganizationID != p.OrganizationID || q.Operation != organization.CheckPermission ||
		q.IncludeTeamRoles || q.RoleCursor != "" || q.Cursor != "" || q.TargetID != "" || q.TeamID != "" || q.DynamicRoleID != "" ||
		v.Organization.Version == 0 || v.Actor.Version == 0 || v.Actor.AuthorizationVersion == 0 || !v.Actor.Role.Valid() {
		return [32]byte{}, false
	}
	// A fixed tuple preserves the distinction between adjacent IDs and between
	// otherwise equal requests with different limits or authority versions.
	parts := []string{providerRoleProjectionProfile, string(q.TenantID), string(q.OrganizationID), string(q.ActorID),
		strconv.FormatUint(v.Organization.Version, 10), strconv.FormatUint(v.Actor.Version, 10),
		strconv.FormatUint(v.Actor.AuthorizationVersion, 10), strconv.FormatUint(uint64(q.Limit), 10)}
	wire, _ := json.Marshal(parts)
	return sha256.Sum256(wire), true
}

type providerRoleProjectionValue struct {
	ObservedMicroseconds int64
	Roles                []organization.DynamicRole
}

func providerRoleProjectionContext(entry [32]byte) (envelope.Context, error) {
	return envelope.NewContext(map[string]string{"owner": providerRoleProjectionProfile, "entry": hex.EncodeToString(entry[:])})
}

func validProviderRoleProjection(q organization.Query, roles []organization.DynamicRole) bool {
	if len(roles) == 0 || len(roles) > int(q.Limit) {
		return false
	}
	var last organization.ID
	for _, role := range roles {
		if role.TenantID != q.TenantID || role.OrganizationID != q.OrganizationID || !scopeID(string(role.ID)) ||
			organization.Role(role.ID).Valid() || role.ID <= last || role.Version == 0 || len(role.Statements) > 64 {
			return false
		}
		last = role.ID
	}
	return true
}

func (p *ProviderRoleProjectionConfig) read(ctx context.Context, q organization.Query, key [32]byte, epoch uint64, requestDeadline time.Time) []organization.DynamicRole {
	bounded, cancel := context.WithTimeout(ctx, providerRoleProjectionBudget)
	defer cancel()
	wire, found, err := p.Store.Read(bounded, key, epoch)
	defer clear(wire)
	if err != nil || !found || len(wire) == 0 || len(wire) > providerRoleProjectionMaxWire {
		return nil
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil || sealed.KeyReference() != p.KeyReference {
		return nil
	}
	aad, err := providerRoleProjectionContext(key)
	if err != nil {
		return nil
	}
	plain, err := p.Envelope.Decrypt(bounded, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || bounded.Err() != nil {
		return nil
	}
	var value providerRoleProjectionValue
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF || !validProviderRoleProjection(q, value.Roles) {
		return nil
	}
	observed, now := time.UnixMicro(value.ObservedMicroseconds), time.Now()
	// Cover the complete caller deadline, including the permission service's
	// uncached final authority check and evaluation after this read returns.
	if observed.After(now) || !now.Before(requestDeadline) || !requestDeadline.Before(observed.Add(providerRoleProjectionMaxAge)) || bounded.Err() != nil {
		return nil
	}
	return value.Roles
}

func (p *ProviderRoleProjectionConfig) write(ctx context.Context, q organization.Query, roles []organization.DynamicRole,
	key [32]byte, epoch uint64, observed time.Time,
) {
	if !validProviderRoleProjection(q, roles) || observed.IsZero() {
		return
	}
	validUntil := observed.Add(providerRoleProjectionMaxAge)
	if !time.Now().Before(validUntil) {
		return
	}
	bounded, cancel := context.WithTimeout(ctx, providerRoleProjectionBudget)
	defer cancel()
	aad, err := providerRoleProjectionContext(key)
	if err != nil {
		return
	}
	plain, err := json.Marshal(providerRoleProjectionValue{ObservedMicroseconds: observed.UnixMicro(), Roles: roles})
	defer clear(plain)
	if err != nil || len(plain) > providerRoleProjectionMaxWire {
		return
	}
	sealed, err := p.Envelope.Encrypt(bounded, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.KeyReference, Context: aad})
	if err != nil {
		return
	}
	wire, err := sealed.MarshalBinary()
	defer clear(wire)
	if err != nil || len(wire) > providerRoleProjectionMaxWire {
		return
	}
	if current, err := p.Store.Advance(bounded, epoch); err != nil || current != epoch {
		return
	}
	ttl := time.Until(validUntil).Truncate(time.Millisecond)
	if ttl > 0 {
		_, _ = p.Store.Write(bounded, key, epoch, wire, ttl)
	}
}
