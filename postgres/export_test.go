package postgres

// NewDirectoryMembershipUpdateAt exposes the preflight-instant constructor to
// integration tests that move the repository clock away from the process's
// time.Now.
var NewDirectoryMembershipUpdateAt = newDirectoryMembershipUpdate
