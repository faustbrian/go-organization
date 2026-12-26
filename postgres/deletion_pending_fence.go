package postgres

import (
	"context"
	"errors"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
)

// DeletionPendingQuery names one admitted organization deletion: the
// organization and the cascade generation its deletion was admitted as.
type DeletionPendingQuery struct {
	TenantID       identity.TenantID
	OrganizationID organization.ID
	CascadeID      organization.CascadeID
	Generation     uint64
}

func (q DeletionPendingQuery) valid() bool {
	if !scope(string(q.TenantID)) || !scope(string(q.OrganizationID)) || q.Generation == 0 {
		return false
	}
	_, err := organization.ParseCascadeID(string(q.CascadeID))
	return err == nil
}

// DeletionPendingObservation is the organization of a pending deletion at
// its current version and credential epoch, with its deletion legal hold.
// Unheld reports an initialized hold that is not placed, at HoldVersion. A
// pending deletion can be held before it closes: a caller that erases data
// must refuse or skip that erasure unless Unheld, read under the same lock.
type DeletionPendingObservation struct {
	Query             DeletionPendingQuery
	Version           uint64
	CredentialVersion uint64
	Unheld            bool
	HoldVersion       uint64
}

// deletionPendingSQL selects the organization only while it is archived with
// exactly the cited cascade generation admitted and no closure. A deleted
// organization always has its closure, and so does an archived-held one.
const deletionPendingSQL = `SELECT o.version::text,o.credential_version::text,
 o.deletion_legal_hold IS FALSE AND o.deletion_legal_hold_version IS NOT NULL,coalesce(o.deletion_legal_hold_version::text,'0')
 FROM organization.organizations o
 JOIN organization.deletion_cascades d USING(tenant_id,organization_id)
 WHERE o.tenant_id=$1 AND o.organization_id=$2 AND o.state='archived' AND d.cascade_id=$3 AND d.generation=$4::numeric AND d.status=5
 AND NOT EXISTS(SELECT 1 FROM organization.deletion_closures c WHERE c.tenant_id=o.tenant_id AND c.organization_id=o.organization_id)`

// deletionPendingStorageSQL reports whether the deletion tables and the
// organization credential epoch exist.
const deletionPendingStorageSQL = `SELECT pg_catalog.to_regclass('organization.deletion_cascades') IS NOT NULL
 AND pg_catalog.to_regclass('organization.deletion_closures') IS NOT NULL
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_attribute a WHERE a.attrelid=pg_catalog.to_regclass('organization.organizations') AND a.attname='credential_version' AND a.attnum>0 AND NOT a.attisdropped)`

// ObserveDeletionPending reads the organization of a pending deletion
// outside any transaction. An organization that is not archived with exactly
// this cascade generation admitted and unclosed is refused as forbidden: an
// active one, one archived without this generation, and one whose deletion
// closed (deleted, or archived-held). Missing deletion or credential-epoch
// storage is unavailable. It grants no authority: a caller fences the
// observation again with RequireDeletionPending in its Work.
func (r *Repository) ObserveDeletionPending(ctx context.Context, q DeletionPendingQuery) (DeletionPendingObservation, error) {
	if r == nil || r.pool == nil || ctx == nil || !q.valid() {
		return DeletionPendingObservation{}, organization.ErrInvalidInput
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var ready bool
	if err := r.pool.Raw().QueryRow(ctx, deletionPendingStorageSQL).Scan(&ready); err != nil {
		return DeletionPendingObservation{}, deletionPendingError(ctx, err)
	}
	if !ready {
		return DeletionPendingObservation{}, organization.ErrUnavailable
	}
	var version, credential, hold string
	var unheld bool
	err := r.pool.Raw().QueryRow(ctx, deletionPendingSQL, q.args()...).Scan(&version, &credential, &unheld, &hold)
	return deletionPendingObservation(ctx, q, version, credential, unheld, hold, err)
}

// RequireDeletionPending fences the organization of a pending deletion in the
// invoking contributor's Work: it share-locks the organization row, as the
// acknowledgement and closure guards do, while it is archived with exactly
// this cascade generation admitted and unclosed, and returns it at its
// current version and credential epoch. Refusals and storage faults are as
// in ObserveDeletionPending. The returned hold is read under the same lock,
// so it is current for the rest of the Work. It owns no transaction and
// grants no authority:
// the caller authorizes its own actor and binds the observation to its
// command.
func (r *Repository) RequireDeletionPending(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, q DeletionPendingQuery) (DeletionPendingObservation, error) {
	if r == nil || ctx == nil || owner == nil || !q.valid() {
		return DeletionPendingObservation{}, organization.ErrInvalidInput
	}
	if _, _, _, err := w.FeatureScope(owner); err != nil {
		return DeletionPendingObservation{}, organization.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, r.maximum)
	defer cancel()
	var ready bool
	rows, err := w.Query(ctx, deletionPendingStorageSQL)
	if err = scanOne(rows, err, &ready); err != nil {
		return DeletionPendingObservation{}, deletionPendingError(ctx, err)
	}
	if !ready {
		return DeletionPendingObservation{}, organization.ErrUnavailable
	}
	var version, credential, hold string
	var unheld bool
	rows, err = w.Query(ctx, deletionPendingSQL+` FOR SHARE OF o`, q.args()...)
	err = scanOne(rows, err, &version, &credential, &unheld, &hold)
	return deletionPendingObservation(ctx, q, version, credential, unheld, hold, err)
}

func (q DeletionPendingQuery) args() []any {
	return []any{string(q.TenantID), string(q.OrganizationID), string(q.CascadeID), strconv.FormatUint(q.Generation, 10)}
}

func deletionPendingObservation(ctx context.Context, q DeletionPendingQuery, version, credential string, unheld bool, hold string, err error) (DeletionPendingObservation, error) {
	if errors.Is(err, pgx.ErrNoRows) {
		return DeletionPendingObservation{}, organization.ErrForbidden
	}
	if err != nil {
		return DeletionPendingObservation{}, deletionPendingError(ctx, err)
	}
	v, err := positive(version)
	if err != nil {
		return DeletionPendingObservation{}, organization.ErrUnavailable
	}
	c, err := positive(credential)
	if err != nil {
		return DeletionPendingObservation{}, organization.ErrUnavailable
	}
	h, err := strconv.ParseUint(hold, 10, 64)
	if err != nil || strconv.FormatUint(h, 10) != hold || unheld && h == 0 {
		return DeletionPendingObservation{}, organization.ErrUnavailable
	}
	return DeletionPendingObservation{Query: q, Version: v, CredentialVersion: c, Unheld: unheld, HoldVersion: h}, nil
}

// deletionPendingError reports the caller's own cancellation or deadline as
// itself and any other fault as unavailable.
func deletionPendingError(ctx context.Context, _ error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return organization.ErrUnavailable
}

// scanOne scans exactly one row and closes rows; no row is pgx.ErrNoRows.
func scanOne(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}, err error, dest ...any) error {
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return pgx.ErrNoRows
	}
	if err := rows.Scan(dest...); err != nil {
		return err
	}
	if rows.Next() {
		return organization.ErrUnavailable
	}
	return rows.Err()
}
