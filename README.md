# OpenSeat Registry

Open-source Rust package registry and supply-chain gate for R, Python, Julia, npm and agent plugins.

Specification: trueopenseat/openseat-registry-spec (`_bmad-output/initiative-registry/`).

## Status

Epic E01 (registry core), stories 1.1 to 1.3: one process gates and serves
hosted, proxy and virtual repositories of the test-only stub type on SQLite
or Postgres. A proxy holds a first request for a never-seen file while it is
fetched, staged and scanned (per-type hold, `503` + `Retry-After` past it),
pre-scans what its indexes list, and is seeded with `openseat-registry seed`.
A virtual lists same-type members in order; the first member holding a
package name serves it. The scheduler closes each UTC day, and
`/{org}/{repo}@YYYY-MM-DD/…` shows that day's view while every download still
passes the live gate. External scanners lease work over `/api/v1/jobs/*` and
read bytes through signed, expiring URLs. Real ecosystem types,
authentication beyond a bootstrap admin, and release packages come with later
stories and epics.

## Run it

```sh
cargo build --release -p registry-server
./target/release/openseat-registry serve --data ./data
# openseat-registry listening on http://127.0.0.1:8470
```

No config file is needed: the database (`registry.db`, SQLite WAL), the
blobs (`blobs/`) and the bootstrap admin token (`bootstrap-admin.token`,
mode 0600) live under `--data`. `openseat-registry check --config
registry.toml` validates a config file; unknown keys are errors.

A release build has no repository type yet. The stub type and its embedded
scanner, used by the tests, are compiled in only with `--features
test-fixtures` and are never shipped.

The client conformance harness (`conformance/client/scenarios/`: hold and
retry scenarios, and dated-snapshot scenarios) and the load suite
(`conformance/load/`) run with the tests and write their reports to
`target/tmp/conformance/`.

## Workspace

| Crate | Role |
|---|---|
| `openseat-error` | `Error {code, fault, message, detail}`, `codes!` (shared with the Hub) |
| `openseat-telemetry` | metric names, OTLP set-up |
| `registry-types` | error codes, ids, digests, names, states, event names |
| `registry-store` | store traits, SQLite + Postgres, migrations, conformance suite |
| `registry-blob` | content-addressed blobs over `object_store` |
| `registry-jobs` | job table service: leases, fencing, backoff, internal workers |
| `registry-lifecycle` | decision state diagram, policy port, membership, download gate |
| `registry-repo` | `RepoType` contract, uploads, index rendering and serving |
| `registry-worker-kit` | lease client SDK for adapters and runners |
| `registry-testkit` | stub type and stub adapter (test fixtures only) |
| `registry-cli` | admin subcommands over `/api/v1` |
| `registry-server` | the `openseat-registry` binary |

## Develop

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo xtask check-deps
cargo test --workspace --all-features
# Postgres too: a database the tests may create schemas in. The store
# conformance suite and the end-to-end, proxy, lease API and virtual and
# snapshot suites run on Postgres; the other suites run on SQLite only.
REGISTRY_TEST_POSTGRES_URL=postgres://user:pass@localhost/registry_test \
  cargo test --workspace --all-features
```

Licensed under Apache-2.0.
