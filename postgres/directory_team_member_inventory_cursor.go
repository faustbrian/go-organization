package postgres

import (
	"encoding/binary"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

const directoryTeamMemberInventoryCursorHeader = "OMI\x00\x01"

// identity.User.Validate bounds each directory ID to 128 bytes. V1 contains
// seven length-prefixed IDs and two uint64 versions, never retained grant data.
const maximumDirectoryTeamMemberInventoryCheckpoint = len(directoryTeamMemberInventoryCursorHeader) + 16 + 7*(2+128)

// ExportDirectoryTeamMemberInventoryCursor explicitly exports a nonzero member
// pager continuation for trusted durable custody. It binds the exact tenant,
// organization, provider, connection, source generation, mapping and parent key.
// The versioned representation is at most 931 bytes and contains private IDs:
// never log it, expose it to browsers or use it as an external transport cursor.
// Invalid scope, mismatched scope and zero cursor return nil and ErrInvalidInput.
// A fresh read still starts with the pager's zero cursor, not a saved checkpoint.
//
// The bytes are not authenticated or encrypted. The caller must persist them
// only inside its existing authenticated, purpose-bound sealed generation
// custody and authenticate that custody before Restore. This package creates no
// checkpoint storage or keys. Export does not change default cursor JSON/text
// redaction and confers no freshness, snapshot, absence or mutation authority.
func ExportDirectoryTeamMemberInventoryCursor(s DirectoryTeamInventoryScope, cursor DirectoryTeamMemberInventoryCursor) ([]byte, error) {
	if !s.valid() || cursor == (DirectoryTeamMemberInventoryCursor{}) || !cursor.validFor(s) {
		return nil, organization.ErrInvalidInput
	}
	checkpoint := make([]byte, 0, maximumDirectoryTeamMemberInventoryCheckpoint)
	checkpoint = append(checkpoint, directoryTeamMemberInventoryCursorHeader...)
	checkpoint = binary.BigEndian.AppendUint64(checkpoint, s.SourceGeneration)
	checkpoint = binary.BigEndian.AppendUint64(checkpoint, s.MappingVersion)
	for _, id := range []string{string(s.TenantID), string(s.OrganizationID), string(s.ProviderID), string(s.ConnectionID), string(cursor.group), string(cursor.team), string(cursor.user)} {
		checkpoint = binary.BigEndian.AppendUint16(checkpoint, uint16(len(id)))
		checkpoint = append(checkpoint, id...)
	}
	return checkpoint, nil
}

// RestoreDirectoryTeamMemberInventoryCursor reconstructs an exact member pager
// continuation from bytes opened by a trusted owner from authenticated,
// purpose-bound sealed generation custody. Never supply external/browser bytes;
// validation here checks shape and identity, not authenticity. The expected
// scope must independently come from the caller's admitted generation.
//
// Missing/empty bytes, unknown versions, malformed or oversized data and any
// scope mismatch return zero and ErrInvalidInput, never a fresh-read fallback.
// Input is bounded before parsing; no input buffer is retained. The restored
// cursor remains a candidate position, not a snapshot, freshness, absence or
// mutation proof. The pager still rechecks its current source authority, and
// protected mutations must independently recheck all their authoritative fences.
func RestoreDirectoryTeamMemberInventoryCursor(s DirectoryTeamInventoryScope, checkpoint []byte) (DirectoryTeamMemberInventoryCursor, error) {
	var zero DirectoryTeamMemberInventoryCursor
	const prefixLength = len(directoryTeamMemberInventoryCursorHeader) + 16
	if len(checkpoint) < prefixLength || len(checkpoint) > maximumDirectoryTeamMemberInventoryCheckpoint || !s.valid() {
		return zero, organization.ErrInvalidInput
	}
	if string(checkpoint[:len(directoryTeamMemberInventoryCursorHeader)]) != directoryTeamMemberInventoryCursorHeader {
		return zero, organization.ErrInvalidInput
	}
	versions := checkpoint[len(directoryTeamMemberInventoryCursorHeader):prefixLength]
	sourceGeneration := binary.BigEndian.Uint64(versions[:8])
	mappingVersion := binary.BigEndian.Uint64(versions[8:])
	remaining := checkpoint[prefixLength:]
	var ids [7]string
	for index := range ids {
		if len(remaining) < 2 {
			return zero, organization.ErrInvalidInput
		}
		length := int(binary.BigEndian.Uint16(remaining[:2]))
		remaining = remaining[2:]
		if length > len(remaining) {
			return zero, organization.ErrInvalidInput
		}
		ids[index] = string(remaining[:length])
		if !scope(ids[index]) {
			return zero, organization.ErrInvalidInput
		}
		remaining = remaining[length:]
	}
	if len(remaining) != 0 {
		return zero, organization.ErrInvalidInput
	}
	cursor := DirectoryTeamMemberInventoryCursor{
		source: DirectoryTeamInventoryScope{TenantID: identity.TenantID(ids[0]), OrganizationID: organization.ID(ids[1]), ProviderID: organization.ID(ids[2]), ConnectionID: organization.ID(ids[3]), SourceGeneration: sourceGeneration, MappingVersion: mappingVersion},
		group:  organization.ID(ids[4]), team: organization.ID(ids[5]), user: identity.UserID(ids[6]),
	}
	if !cursor.validFor(s) {
		return zero, organization.ErrInvalidInput
	}
	return cursor, nil
}
