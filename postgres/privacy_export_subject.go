package postgres

import (
	"context"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// PrivacyExportSubjectConfig bounds the complete retained native partition.
// MaximumMemberships is 1..4096. MaximumBytes is 2..(1 MiB-4096), the public
// FragmentWork.Stage chunk ceiling. Excess data is unavailable, never truncated.
type PrivacyExportSubjectConfig struct {
	MaximumMemberships uint32
	MaximumBytes       uint64
}

// PrivacyExportSubjectContributor reads native organization metadata and retained
// static memberships. It borrows only the original privacy invocation's Work;
// it has no pool, transaction, authority copy or mutable retained state. Concurrent
// calls must use separate serial-use Work. Dynamic assignment evidence is not
// omitted: its scoped presence or an inconclusive bounded probe denies this
// static-only projection. Install the visibility and all-state subject-index
// migrations before selecting it. This does not activate a complete export.
type PrivacyExportSubjectContributor struct{ config PrivacyExportSubjectConfig }

var _ kernel.PrivacyExportStagedContributor = (*PrivacyExportSubjectContributor)(nil)

// NewPrivacyExportSubjectContributor selects an immutable bounded reader. Invalid
// limits return ErrInvalidInput; construction does not install or qualify storage.
func NewPrivacyExportSubjectContributor(config PrivacyExportSubjectConfig) (*PrivacyExportSubjectContributor, error) {
	if !validPrivacySubjectConfig(config) {
		return nil, organization.ErrInvalidInput
	}
	return &PrivacyExportSubjectContributor{config: config}, nil
}

func validPrivacySubjectConfig(c PrivacyExportSubjectConfig) bool {
	return c.MaximumMemberships > 0 && c.MaximumMemberships <= 4096 && c.MaximumBytes >= 2 && c.MaximumBytes <= (1<<20)-4096
}

func (*PrivacyExportSubjectContributor) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "organization", ContractID: "organization/privacy-cut-v1", Version: 1}
}

func (p *PrivacyExportSubjectContributor) CapturePrivacyExportCut(ctx context.Context, w kernel.PrivacyExportCutWork) (uint64, error) {
	if p == nil || ctx == nil || !validPrivacySubjectConfig(p.config) {
		return 0, organization.ErrInvalidInput
	}
	return capturePrivacySubjectCut(ctx, w, p, p.config, nil)
}

func capturePrivacySubjectCut(ctx context.Context, w kernel.PrivacyExportCutWork, owner kernel.PrivacyExportStagedContributor, config PrivacyExportSubjectConfig, directory *PrivacyDirectoryMembershipExportContributor) (uint64, error) {
	tenant, subject, projection, err := w.Scope(owner)
	if err != nil {
		return 0, err
	}
	if projection.ContributorID != "organization" || projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
		return 0, identity.UnavailableError{}
	}
	if directory != nil {
		// The kernel verifies original admission and frozen-registry instance
		// identity, and poisons Work on denial. A descriptor match is not enough.
		if err := w.RequireStagedCompanion(owner, directory); err != nil {
			return 0, err
		}
	}
	catalogRows, err := w.Query(ctx, owner, privacySubjectCatalogSQL)
	if err != nil {
		return 0, err
	}
	catalog, err := readPrivacySubjectCatalog(catalogRows)
	if err != nil {
		return 0, err
	}
	sql := privacySubjectSQL(catalog)
	if directory != nil {
		if !catalog.directory {
			return 0, identity.UnavailableError{}
		}
		sql = privacySubjectSQLWithDirectoryCompanion(catalog)
	}
	rows, err := w.Query(ctx, owner, sql, string(tenant), string(subject), nil, int32(config.MaximumMemberships+1)) // #nosec G115 -- configuration validation bounds MaximumMemberships to 1..4096.
	if err != nil {
		return 0, err
	}
	position, records, err := readPrivacySubject(rows, config.MaximumMemberships)
	if err != nil {
		return 0, err
	}
	if _, err := encodePrivacySubject(records, config.MaximumBytes); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return position, nil
}

func (p *PrivacyExportSubjectContributor) CapturePrivacyExportFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork) (kernel.PrivacyExportFragmentCapture, error) {
	if p == nil || ctx == nil || !validPrivacySubjectConfig(p.config) {
		return kernel.PrivacyExportFragmentCapture{}, organization.ErrInvalidInput
	}
	return capturePrivacySubjectFragment(ctx, w, p, p.config, nil)
}

func capturePrivacySubjectFragment(ctx context.Context, w kernel.PrivacyExportFragmentWork, owner kernel.PrivacyExportStagedContributor, config PrivacyExportSubjectConfig, directory *PrivacyDirectoryMembershipExportContributor) (kernel.PrivacyExportFragmentCapture, error) {
	zero := kernel.PrivacyExportFragmentCapture{}
	tenant, subject, binding, err := w.Scope(owner)
	if err != nil {
		return zero, err
	}
	if binding.ContributorID != "organization" || binding.ProjectionID != identity.PrivacyExportStagedSubjectV1 ||
		binding.ContractMajor != 1 || binding.ContractMinor != 0 || binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
		return zero, identity.UnavailableError{}
	}
	if directory != nil {
		if err := w.RequireStagedCompanion(owner, directory); err != nil {
			return zero, err
		}
	}
	catalogRows, err := w.Query(ctx, owner, privacySubjectCatalogSQL)
	if err != nil {
		return zero, err
	}
	catalog, err := readPrivacySubjectCatalog(catalogRows)
	if err != nil {
		return zero, err
	}
	sql := privacySubjectSQL(catalog)
	if directory != nil {
		if !catalog.directory {
			return zero, identity.UnavailableError{}
		}
		sql = privacySubjectSQLWithDirectoryCompanion(catalog)
	}
	// This statement, not an earlier frontier query or the identity user lock,
	// binds mutable shared metadata to the saved tenant visibility.
	rows, err := w.Query(ctx, owner, sql, string(tenant), string(subject), strconv.FormatUint(binding.Checkpoint.Position, 10), int32(config.MaximumMemberships+1)) // #nosec G115 -- configuration validation bounds MaximumMemberships to 1..4096.
	if err != nil {
		return zero, err
	}
	position, records, err := readPrivacySubject(rows, config.MaximumMemberships)
	if err != nil {
		return zero, err
	}
	content, err := encodePrivacySubject(records, config.MaximumBytes)
	if err != nil {
		return zero, err
	}
	result := kernel.PrivacyExportFragmentCapture{Position: position, Classification: identity.PrivacyExportFragmentNotApplicable}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if len(records) != 0 {
		if err := w.Stage(ctx, owner, content); err != nil {
			return zero, err
		}
		result.Classification = identity.PrivacyExportFragmentData
	}
	return result, nil
}

type privacySubjectRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type privacySubjectCatalog struct{ direct, team, members, provider, directory bool }

const privacySubjectAccessPathSQL = `EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 WHERE i.indexrelid=to_regclass('organization.organization_membership_subject')
 AND i.indrelid='organization.memberships'::regclass AND i.indisvalid AND i.indisready
 AND NOT i.indisunique AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indnkeyatts=3 AND i.indnatts=3
 AND c.relam=(SELECT oid FROM pg_catalog.pg_am WHERE amname='btree')
 AND i.indkey::text=(SELECT string_agg(a.attnum::text,' ' ORDER BY k.ordinality)
 FROM unnest(ARRAY['tenant_id','user_id','organization_id']) WITH ORDINALITY k(name,ordinality)
 JOIN pg_catalog.pg_attribute a ON a.attrelid=i.indrelid AND a.attname=k.name AND NOT a.attisdropped)
)`

const privacySubjectCatalogSQL = `SELECT
 to_regclass('organization.role_bindings') IS NOT NULL,
 to_regclass('organization.team_role_bindings') IS NOT NULL,
 to_regclass('organization.team_memberships') IS NOT NULL,
 to_regclass('organization.provider_role_grants') IS NOT NULL,
 to_regclass('organization.directory_team_role_grants') IS NOT NULL,` + privacySubjectAccessPathSQL

func readPrivacySubjectCatalog(rows privacySubjectRows) (privacySubjectCatalog, error) {
	var result privacySubjectCatalog
	defer rows.Close()
	var indexed bool
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return result, err
		}
		return result, identity.UnavailableError{}
	}
	if err := rows.Scan(&result.direct, &result.team, &result.members, &result.provider, &result.directory, &indexed); err != nil {
		return privacySubjectCatalog{}, err
	}
	if rows.Next() || !indexed || result.team && !result.members {
		return privacySubjectCatalog{}, identity.UnavailableError{}
	}
	return result, rows.Err()
}

func privacySubjectSQL(c privacySubjectCatalog) string {
	return buildPrivacySubjectSQL(c, false)
}

// The staged caller must first require the exact Directory companion in the
// original Work. Its reader owns the directory-role projection.
func privacySubjectSQLWithDirectoryCompanion(c privacySubjectCatalog) string {
	return buildPrivacySubjectSQL(c, true)
}

// Organization-first role and team keys require a bounded prefix. Deny an
// inconclusive prefix rather than scanning a large organization.
func buildPrivacySubjectSQL(c privacySubjectCatalog, directoryCompanion bool) string {
	qualified := []string{"true"}
	if c.direct {
		qualified = append(qualified, `(SELECT count(*)<=64 AND count(*) FILTER(WHERE r.user_id=$2)=0 FROM (
 SELECT user_id FROM organization.role_bindings WHERE tenant_id=$1 AND organization_id=m.organization_id
 ORDER BY role_id,user_id LIMIT 65) r)`)
	}
	if c.team {
		qualified = append(qualified, `(SELECT count(*)<=64 AND coalesce(bool_and(t.user_id<>$2 OR NOT EXISTS(
 SELECT 1 FROM organization.team_role_bindings b WHERE b.tenant_id=$1 AND b.organization_id=m.organization_id AND b.team_id=t.team_id LIMIT 1)),true)
 FROM (SELECT team_id,user_id FROM organization.team_memberships WHERE tenant_id=$1 AND organization_id=m.organization_id
 ORDER BY team_id,user_id LIMIT 65) t)`)
	}
	if c.provider {
		qualified = append(qualified, `(SELECT count(*)<=64 AND coalesce(bool_and(r.role_count=0),true) FROM (
 SELECT cardinality(role_ids) AS role_count FROM organization.provider_role_grants WHERE tenant_id=$1 AND organization_id=m.organization_id AND user_id=$2
 ORDER BY provider_id LIMIT 65) r)`)
	}
	if c.directory && !directoryCompanion {
		qualified = append(qualified, `NOT EXISTS(SELECT 1 FROM organization.directory_team_role_grants
 WHERE tenant_id=$1 AND organization_id=m.organization_id AND user_id=$2 LIMIT 1)`)
	}
	guard := []string{privacySubjectAccessPathSQL}
	for i, table := range []string{"role_bindings", "team_role_bindings", "team_memberships", "provider_role_grants", "directory_team_role_grants"} {
		present := []bool{c.direct, c.team, c.members, c.provider, c.directory}[i]
		guard = append(guard, "(to_regclass('organization."+table+"') IS NOT NULL)="+strconv.FormatBool(present))
	}
	return `WITH frontier AS MATERIALIZED (
 SELECT coalesce(t.privacy_export_visibility,i.baseline) AS position
 FROM organization.privacy_export_visibility_installation i
 LEFT JOIN organization.tenant_locks t ON t.tenant_id=$1
 WHERE i.singleton AND (t.tenant_id IS NOT NULL OR NOT EXISTS(SELECT 1 FROM organization.organizations WHERE tenant_id=$1))
 AND ($3::numeric IS NULL OR coalesce(t.privacy_export_visibility,i.baseline)=$3::numeric)
 AND ` + strings.Join(guard, " AND ") + `
), members AS MATERIALIZED (
 SELECT m.organization_id,m.role,m.state FROM organization.memberships m CROSS JOIN frontier
 WHERE m.tenant_id=$1 AND m.user_id=$2 ORDER BY m.organization_id LIMIT $4::integer
)
SELECT f.position::text,m.organization_id,o.name,o.slug,o.state,m.role,m.state,(` + strings.Join(qualified, " AND ") + `) AS qualified
FROM frontier f LEFT JOIN members m ON true
-- LIMIT preserves the parameterized unique-PK probe. A flattenable join lets
-- the normal planner hash every organization in the tenant for a tiny page.
LEFT JOIN LATERAL (SELECT name,slug,state FROM organization.organizations o
 WHERE o.tenant_id=$1 AND o.organization_id=m.organization_id LIMIT 1) o ON true
ORDER BY m.organization_id`
}

type privacySubjectRecord struct{ id, name, slug, lifecycle, role, state string }

func readPrivacySubject(rows privacySubjectRows, maximum uint32) (uint64, []privacySubjectRecord, error) {
	defer rows.Close()
	var position uint64
	var records []privacySubjectRecord
	seenEmpty := false
	for rows.Next() {
		var raw string
		var id, name, slug, lifecycle, role, state *string
		var qualified bool
		if err := rows.Scan(&raw, &id, &name, &slug, &lifecycle, &role, &state, &qualified); err != nil {
			return 0, nil, err
		}
		current, err := positive(raw)
		if err != nil || current > math.MaxInt64 || !qualified || position != 0 && position != current {
			return 0, nil, identity.UnavailableError{}
		}
		position = current
		if id == nil {
			if seenEmpty || len(records) != 0 || name != nil || slug != nil || lifecycle != nil || role != nil || state != nil {
				return 0, nil, identity.UnavailableError{}
			}
			seenEmpty = true
			continue
		}
		if seenEmpty || uint32(len(records)) >= maximum || name == nil || slug == nil || lifecycle == nil || role == nil || state == nil || // #nosec G115 -- this check stops records growing past maximum, a uint32, so its length always fits.
			len(records) != 0 && records[len(records)-1].id >= *id {
			return 0, nil, identity.UnavailableError{}
		}
		records = append(records, privacySubjectRecord{*id, *name, *slug, *lifecycle, *role, *state})
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	if position == 0 {
		return 0, nil, identity.UnavailableError{}
	}
	return position, records, nil
}

func encodePrivacySubject(records []privacySubjectRecord, maximum uint64) ([]byte, error) {
	if len(records) == 0 {
		return nil, nil
	}
	content := []byte{'['}
	appendRow := func(row any) error {
		wire, err := json.Marshal(row)
		if err != nil || uint64(len(content)+len(wire)+2) > maximum {
			return identity.UnavailableError{}
		}
		if len(content) > 1 {
			content = append(content, ',')
		}
		content = append(content, wire...)
		return nil
	}
	for _, r := range records {
		if _, err := identity.ParseIdentifierID(r.id); err != nil || len(r.name) == 0 || len(r.name) > 256 || !utf8.ValidString(r.name) ||
			r.lifecycle != "active" && r.lifecycle != "archived" && r.lifecycle != "deleted" ||
			!organization.Role(r.role).Valid() || r.state != "active" && r.state != "removed" {
			return nil, identity.UnavailableError{}
		}
		if r.slug != "" {
			if _, err := identity.ParseIdentifierID(r.slug); err != nil {
				return nil, identity.UnavailableError{}
			}
		}
		row := struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			Slug string `json:"slug,omitempty"`
		}{r.id, r.name, r.slug}
		if err := appendRow(row); err != nil {
			return nil, err
		}
	}
	for _, r := range records {
		// Within the sealed tenant/subject, organization ID is exactly the
		// remaining native membership-key component, not a global new identity.
		row := struct {
			ID             string   `json:"id"`
			OrganizationID string   `json:"organization_id"`
			Roles          []string `json:"roles"`
		}{r.id, r.id, []string{r.role}}
		if err := appendRow(row); err != nil {
			return nil, err
		}
	}
	return append(content, ']'), nil
}
