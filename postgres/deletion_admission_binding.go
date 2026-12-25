package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

// storedAdmissionBinding is the canonical JSON form of an admission command
// binding. The conversion drops CommandBinding's methods, so encoding uses
// the plain exported fields.
type storedAdmissionBinding identity.CommandBinding

// recordAdmissionBinding keeps the admission command's binding beside its
// cascade, when DeletionAdmissionBindingMigrationSource is installed.
func recordAdmissionBinding(ctx context.Context, w kernel.Work, b identity.CommandBinding, org organization.ID, cascade organization.CascadeID, generation uint64) error {
	var present bool
	rows, err := w.Query(ctx, `SELECT to_regclass('organization.deletion_admission_bindings') IS NOT NULL`)
	if err = one(rows, err, &present); err != nil || !present {
		return err
	}
	raw, err := json.Marshal(storedAdmissionBinding(b))
	defer clear(raw)
	if err != nil {
		return identity.UnavailableError{}
	}
	_, err = w.Exec(ctx, `INSERT INTO organization.deletion_admission_bindings(tenant_id,organization_id,cascade_id,generation,binding) VALUES($1,$2,$3,$4::numeric,$5)`,
		string(b.TenantID), string(org), string(cascade), strconv.FormatUint(generation, 10), raw)
	return err
}

// decodeAdmissionBinding reads a kept admission binding back and accepts only
// the exact canonical encoding of the organization's own deletion admission:
// the user who admitted it, the organization as its record and its cascade's
// command.
func decodeAdmissionBinding(raw []byte, tenant identity.TenantID, org organization.ID, command identity.CommandID) (identity.CommandBinding, error) {
	var zero identity.CommandBinding
	var stored storedAdmissionBinding
	if len(raw) == 0 || len(raw) > 4096 || json.Unmarshal(raw, &stored) != nil {
		return zero, identity.UnavailableError{}
	}
	canonical, err := json.Marshal(stored)
	defer clear(canonical)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, identity.UnavailableError{}
	}
	b := identity.CommandBinding(stored)
	if b.ValidateFor(organization.Delete.Descriptor()) != nil || b.CommandID != command || b.TenantID != tenant || b.RecordID != string(org) ||
		b.ActorKind != authorization.SubjectUser || b.UserID == "" || b.ActorID != identity.ActorID(b.UserID) {
		return zero, identity.UnavailableError{}
	}
	return b, nil
}
