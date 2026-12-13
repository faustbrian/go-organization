package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	organization "github.com/faustbrian/go-organization"
)

const directoryTeamMemberField = "organization.directory-team-member-source"

// DirectoryTeamMemberSource names the exact authenticated direct member edge
// used by a last parent write. It is not a unique origin, effective grant or
// removal authority. ProviderVersion is the provider source incarnation;
// MappingVersion and ConnectionVersion retain the source owner's exact epochs.
// The source owner must authenticate these facts in the original Work and final
// commit; constructing this detached claim does not authenticate anything.
type DirectoryTeamMemberSource struct {
	Scope                                              DirectoryTeamGrantScope
	MemberResourceID                                   organization.ID
	ProviderVersion, MappingVersion, ConnectionVersion uint64
}

func (s DirectoryTeamMemberSource) valid() bool {
	return s.Scope.validate() && scope(string(s.MemberResourceID)) && s.ProviderVersion != 0 && s.MappingVersion != 0 && s.ConnectionVersion != 0
}

func (DirectoryTeamMemberSource) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.DirectoryTeamMemberSource(redacted)"))
}

func (DirectoryTeamMemberSource) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

type directoryTeamMemberState struct {
	source DirectoryTeamMemberSource
	digest [32]byte
}

// NewDirectoryTeamGrantUpdateWithMemberSource opts a new original command into
// last-member-write provenance. It preserves the existing grant Field, RecordID
// and lifecycle. Include MemberSourceField in that same command before reserving
// it. Existing Apply/Require methods atomically persist and fence the optional
// source, including mixed role updates. Install DirectoryTeamMemberMigrationSource
// before enabling this constructor. Never add evidence to a settled command.
func NewDirectoryTeamGrantUpdateWithMemberSource(input DirectoryTeamGrantInput, source DirectoryTeamMemberSource) (DirectoryTeamGrantUpdate, error) {
	if !source.valid() || source.Scope != input.Scope {
		return DirectoryTeamGrantUpdate{}, organization.ErrInvalidInput
	}
	update, err := NewDirectoryTeamGrantUpdate(input)
	if err != nil {
		return DirectoryTeamGrantUpdate{}, err
	}
	// Source refuses implicit JSON disclosure. This private wire retains the
	// existing grant encoding and explicitly selects only command-bound evidence.
	wire, err := json.Marshal(struct {
		Grant                                              DirectoryTeamGrantInput
		MemberResourceID                                   organization.ID
		ProviderVersion, MappingVersion, ConnectionVersion uint64
	}{input, source.MemberResourceID, source.ProviderVersion, source.MappingVersion, source.ConnectionVersion})
	if err != nil {
		return DirectoryTeamGrantUpdate{}, organization.ErrInvalidInput
	}
	defer clear(wire)
	digest := sha256.Sum256(append([]byte("organization.directory-team-member-update.v1\x00"), wire...))
	update.state.member = &directoryTeamMemberState{source: source, digest: digest}
	return update, nil
}

// MemberSourceField returns the separate immutable command commitment. Legacy
// and zero updates return ErrInvalidInput; neither manufactures attribution.
func (u DirectoryTeamGrantUpdate) MemberSourceField() (identity.FeatureField, error) {
	if u.state == nil || u.state.member == nil {
		return identity.FeatureField{}, organization.ErrInvalidInput
	}
	return identity.FeatureField{Name: directoryTeamMemberField, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: bytes.Clone(u.state.member.digest[:])}}, nil
}

// MatchesMemberSource compares the complete frozen source and direction. It
// does not establish authentication, freshness, uniqueness or effective access.
func (u DirectoryTeamGrantUpdate) MatchesMemberSource(source DirectoryTeamMemberSource, active bool) bool {
	return u.state != nil && u.state.member != nil && u.state.member.source == source && u.state.input.Active == active
}

func requireDirectoryTeamMemberBinding(command identity.Command, update DirectoryTeamGrantUpdate) error {
	spec, ok := command.Feature()
	if !ok || update.state == nil {
		return identity.ForbiddenError{}
	}
	matches := 0
	for _, field := range spec.Fields {
		if field.Name != directoryTeamMemberField {
			continue
		}
		if update.state.member == nil || field.Value.Kind != identity.FeatureBytes || !bytes.Equal(field.Value.Bytes, update.state.member.digest[:]) {
			return identity.ForbiddenError{}
		}
		matches++
	}
	if update.state.member == nil && matches == 0 || update.state.member != nil && matches == 1 {
		return nil
	}
	return identity.ForbiddenError{}
}

func directoryTeamMemberArgs(update DirectoryTeamGrantUpdate) []any {
	s := update.state.input.Scope
	return []any{string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID), string(s.GroupID), string(s.TeamID), string(s.UserID)}
}

// Old writers never touch the optional table. Their advancing parent version
// invalidates an older row; a genuine no-write leaves the same last writer.
func persistDirectoryTeamMember(ctx context.Context, w kernel.Work, update DirectoryTeamGrantUpdate) error {
	if update.state.member == nil {
		return nil
	}
	source := update.state.member.source
	args := append(directoryTeamMemberArgs(update), string(source.MemberResourceID), strconv.FormatUint(update.AfterVersion(), 10),
		strconv.FormatUint(update.state.input.MemberVersion, 10), strconv.FormatUint(source.ProviderVersion, 10),
		strconv.FormatUint(source.MappingVersion, 10), strconv.FormatUint(source.ConnectionVersion, 10))
	n, err := w.Exec(ctx, upsertDirectoryTeamMemberSQL, args...)
	if err != nil {
		return err
	}
	if n != 1 {
		return identity.ConflictError{}
	}
	return nil
}

const upsertDirectoryTeamMemberSQL = `INSERT INTO organization.directory_team_member_sources
(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id,member_resource_id,grant_version,organization_member_version,provider_version,mapping_version,connection_version)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::numeric,$10::numeric,$11::numeric,$12::numeric,$13::numeric)
ON CONFLICT(tenant_id,organization_id,provider_id,connection_id,group_id,team_id,user_id) DO UPDATE SET
member_resource_id=EXCLUDED.member_resource_id,grant_version=EXCLUDED.grant_version,organization_member_version=EXCLUDED.organization_member_version,
provider_version=EXCLUDED.provider_version,mapping_version=EXCLUDED.mapping_version,connection_version=EXCLUDED.connection_version`

func requireDirectoryTeamMemberRow(ctx context.Context, w kernel.Work, update DirectoryTeamGrantUpdate) error {
	if update.state.member == nil {
		return nil
	}
	rows, err := w.Query(ctx, directoryTeamMemberRowSQL, directoryTeamMemberArgs(update)...)
	var resource, grant, member, provider, mapping, connection string
	if err := one(rows, err, &resource, &grant, &member, &provider, &mapping, &connection); err != nil {
		return err
	}
	s := update.state.member.source
	if resource != string(s.MemberResourceID) || grant != strconv.FormatUint(update.AfterVersion(), 10) || member != strconv.FormatUint(update.state.input.MemberVersion, 10) ||
		provider != strconv.FormatUint(s.ProviderVersion, 10) || mapping != strconv.FormatUint(s.MappingVersion, 10) || connection != strconv.FormatUint(s.ConnectionVersion, 10) {
		return identity.ForbiddenError{}
	}
	return nil
}

const directoryTeamMemberRowSQL = `SELECT member_resource_id::text,grant_version::text,organization_member_version::text,provider_version::text,mapping_version::text,connection_version::text
FROM organization.directory_team_member_sources WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND group_id=$5 AND team_id=$6 AND user_id=$7 FOR SHARE`
