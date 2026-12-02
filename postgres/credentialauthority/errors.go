package credentialauthority

import (
	"context"
	"errors"
	"strconv"

	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func positive(raw string) (uint64, error) {
	n, e := strconv.ParseUint(raw, 10, 64)
	if e != nil || n == 0 || strconv.FormatUint(n, 10) != raw {
		return 0, organization.ErrUnavailable
	}
	return n, nil
}

func storageError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, identity.ErrUserAbsent) {
		return organization.ErrForbidden
	}
	var p *pgconn.PgError
	if errors.As(err, &p) && (p.Code == "23505" || p.Code == "40001" || p.Code == "40P01") {
		return organization.ErrConflict
	}
	return organization.ErrUnavailable
}

func one(rows *kernel.WorkRows, err error, targets ...any) error {
	if err != nil {
		return err
	}
	if rows == nil {
		return identity.UnavailableError{}
	}
	defer rows.Close()
	if !rows.Next() {
		if err = rows.Err(); err != nil {
			return err
		}
		return identity.ForbiddenError{}
	}
	if err = rows.Scan(targets...); err != nil {
		return err
	}
	if rows.Next() {
		return identity.UnavailableError{}
	}
	return rows.Err()
}

func authorityError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	switch err {
	case authority.ErrAuthorityConflict, authority.ErrAuthorityOverflow:
		return identity.ConflictError{}
	case authority.ErrAuthorityDenied:
		return identity.ForbiddenError{}
	}
	return identity.UnavailableError{}
}

func publicTeamAuthorityError(err error) error {
	if err == authority.ErrAuthorityDenied || err == authority.ErrAuthorityConflict || err == authority.ErrAuthorityOverflow {
		return organization.ErrForbidden
	}
	if err == context.Canceled || err == context.DeadlineExceeded {
		return err
	}
	return organization.ErrUnavailable
}
