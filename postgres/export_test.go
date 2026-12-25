package postgres

// NewDirectoryMembershipUpdateAt exposes the preflight-instant constructor to
// integration tests that move the repository clock away from the process's
// time.Now.
var NewDirectoryMembershipUpdateAt = newDirectoryMembershipUpdate

// DecodeAdmissionBinding exposes the kept admission binding decoder to the
// integration tests.
var DecodeAdmissionBinding = decodeAdmissionBinding
