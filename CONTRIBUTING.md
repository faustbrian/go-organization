# Contributing

This repository implements an experimental storage-neutral organization and
membership policy API. The root is a prerequisite for the separately delivered
native PostgreSQL adapter, not a durable backend on its own or a stable release.
Read [AGENTS.md](AGENTS.md), [the full later scope](docs/goal.md) and
[SECURITY.md](SECURITY.md). Historical planning records do not establish runtime
or release qualification.

## Verification

Use the Go version in `.go-version`; the module minimum remains Go 1.27.0. An
isolated checkout needs no sibling repositories.

`scripts/check.sh` runs the same checks as CI for the root, `postgres` and
`postgres/consumer` modules: `go vet`, `go test` with the `integration` build
tag, the glippy lint configured in `.glippy.toml` and govulncheck. Each module
builds against its own `go.mod`, because `postgres/consumer` pins published
versions of the root and adapter. Tool versions are pinned in `tools/go.mod`,
so the Go toolchain is the only prerequisite. Run one step with
`scripts/check.sh test` (or `vet`, `lint`, `vuln`).

The adapter integration tests need a disposable, loopback UTF-8 PostgreSQL
selected with `GOLIB_ORGANIZATION_TEST_POSTGRES_DSN`; CI provides one. Changed
concurrency and hostile-input boundaries also need focused race/fuzz evidence.
Root unit tests prove policy and transaction handoff, not native persistence.
A green run does not establish full platform qualification or a stable module
release.

glippy accepts the existing findings recorded in each module's
`.glippy-baseline.json`; new findings fail. Fix a finding, or suppress it
inline with `//glippy:ignore <rule> <reason>`. Secret scanning runs gitleaks
with `.gitleaks.toml` over each pull request's and push's new commits, and the
full history on the weekly schedule.
