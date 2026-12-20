package organization

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
)

// Kind is a separate wire field, never an invented or reserved role-ID prefix.
const roleDirectoryCursorPrefix = "role-directory-v1: "

func encodeRoleDirectoryCursor(kind RoleDirectoryKind, key string, scope [32]byte) RoleDirectoryCursor {
	wire := make([]byte, 36+len(key))
	wire[0], wire[1] = 1, byte(kind)
	copy(wire[2:34], scope[:])
	binary.BigEndian.PutUint16(wire[34:36], uint16(len(key)))
	copy(wire[36:], key)
	return RoleDirectoryCursor(roleDirectoryCursorPrefix + base64.RawURLEncoding.EncodeToString(wire))
}
func parseRoleDirectoryCursor(cursor RoleDirectoryCursor) (RoleDirectoryKind, string, [32]byte, error) {
	var scope [32]byte
	bad := func() (RoleDirectoryKind, string, [32]byte, error) { return 0, "", [32]byte{}, ErrInvalidInput }
	if cursor == "" {
		return 0, "", scope, nil
	}
	if len(cursor) > 512 || !strings.HasPrefix(string(cursor), roleDirectoryCursorPrefix) {
		return bad()
	}
	wire, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(string(cursor), roleDirectoryCursorPrefix))
	if err != nil || len(wire) < 37 || wire[0] != 1 || int(binary.BigEndian.Uint16(wire[34:36])) != len(wire)-36 {
		return bad()
	}
	kind, key := RoleDirectoryKind(wire[1]), string(wire[36:])
	if !safeID(key) || kind != RoleDirectoryStatic && kind != RoleDirectoryDynamic || kind == RoleDirectoryStatic && !Role(key).Valid() {
		return bad()
	}
	copy(scope[:], wire[2:34])
	return kind, key, scope, nil
}
func (s *Service) roleDirectoryScope(v View) [32]byte {
	base := s.organizationCursorScope(v.Organization.TenantID, v.Actor.UserID)
	h := sha256.New()
	_, _ = h.Write([]byte("organization.role.list.directory.cursor.v1\x00"))
	_, _ = h.Write(base[:])
	var width [2]byte
	for _, value := range []string{string(v.Organization.ID), string(v.Actor.Role), s.config.DynamicRoles.Fingerprint()} {
		binary.BigEndian.PutUint16(width[:], uint16(len(value)))
		_, _ = h.Write(width[:])
		_, _ = h.Write([]byte(value))
	}
	var version [8]byte
	for _, value := range []uint64{v.Organization.Version, v.Actor.Version, v.Actor.AuthorizationVersion} {
		binary.BigEndian.PutUint64(version[:], value)
		_, _ = h.Write(version[:])
	}
	var scope [32]byte
	copy(scope[:], h.Sum(nil))
	return scope
}
