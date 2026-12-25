# OpenSeat Registry

Open-source Rust package registry and supply-chain gate for R, Python, Julia, npm and agent plugins.

Specification: trueopenseat/openseat-registry-spec (`_bmad-output/initiative-registry/`).

## Status

Epic E01 (registry core), stories 1.1 to 1.4: one process gates and serves
hosted, proxy and virtual repositories of the test-only stub type on SQLite
or Postgres. A proxy holds a first request for a never-seen file while it is
fetched, staged and scanned (per-type hold, `503` + `Retry-After` past it),
pre-scans what its indexes list, and is seeded with `openseat-registry seed`.
A virtual lists same-type members in order; the first member holding a
package name serves it. The scheduler closes each UTC day, and
`/{org}/{repo}@YYYY-MM-DD/…` shows that day's view while every download still
passes the live gate. External scanners lease work over `/api/v1/jobs/*` and
read bytes through signed, expiring URLs. The same binary runs as several
`serve` replicas over Postgres and S3 with one scheduler elected by a fenced
database lease, and ships as signed `.deb`, `.rpm`, OCI and static packages
(`packaging/README.md`). Real ecosystem types and authentication beyond a
bootstrap admin come with later epics.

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

## Run it as an HA cluster

Every replica runs the same binary with the same config over Postgres and
an S3 bucket; each may hold both roles (`--role serve,scheduler`), and one
at a time runs the scheduler (lease `scheduler.lease_ttl`, default 15 s,
renewed every `scheduler.renew_every`; a replica that loses it stops its
scheduler work, and its writes carry a fencing number that a newer holder
makes stale). See `packaging/registry.toml.example`:

```toml
[store]
backend = "postgres"
url_file = "/etc/openseat-registry/secrets/db-url"
[bootstrap]
admin_token_file = "/etc/openseat-registry/secrets/admin-token"
[[blob_urls.keys]]
kid = "k1"
file = "/etc/openseat-registry/secrets/blob-url-k1.key"
[blobs]
backend = "s3"
[blobs.s3]
bucket = "openseat-registry"
endpoint = "https://s3.example.org"   # leave out for AWS
credentials = "env"                   # AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY, or "instance"
```

The bucket needs a lifecycle rule that aborts incomplete multipart uploads
(`AbortIncompleteMultipartUpload`, `DaysAfterInitiation` 1): a crash in the
middle of an upload leaves one, and the registry's staging sweep
(`blobs.staging_ttl`, minimum 1 h) removes completed staging objects only.
`packaging/README.md`, "S3 bucket: abort incomplete multipart uploads", has
an example rule.

Migrations stay runnable by the previous build (`min_compatible`), so
replicas upgrade one at a time; `scripts/rolling-upgrade-check.sh` proves it
against the previous commit.

### The fleet floor

Some features write data that an older version would misread, and so serve
files it should refuse. They wait until no older replica can have the store
open. `openseat-registry fleet status` shows the replicas, the floor (the
lowest schema level that may open the store) and what waits for what.

Usually there is nothing to do. On SQLite, and on every store created by a
version that has this command, the floor rises by itself at the first use of
such a feature. On Postgres that is once the last older replica has stopped:
at once after a clean stop, after 90 seconds otherwise.

**Once, on a Postgres store created before this command existed**: those
versions do not record themselves, so only you know whether one still runs.
Stop them all, do not pause them, and then run

```sh
openseat-registry fleet finalize --all-nodes-upgraded
```

A replica of such a version that was only paused serves again when it wakes,
and nothing can stop it from serving a file it should refuse.

**Rollback.** Until the floor has risen, the previous version starts on the
store as before. After that it is refused with `store.schema_too_new`: go
forward, or restore a backup. To decide yourself when that point is, set
`[fleet] finalize = "manual"` on every replica and run `fleet finalize` when
no rollback is wanted; the features stay off until then.

**What a replica does.** It looks at the floor every 10 seconds. If it has not
managed to for 30 seconds, it looks again before it answers, and answers `503
fleet.node_stale` while it cannot. If the floor is above its own level it
answers `503 store.schema_too_new` and stops with status 1. So a replica that
is slow, paused or cut off from Postgres never serves on an old look; it is
counted as running for 90 seconds after its last one, by the database's
clock, so differing clocks on the replicas do not matter.

**If the floor was raised by mistake**, every replica below it stops and is
refused at the next start. No command raises it above the replica that
answers, or past an older replica that runs, so this takes a direct write to
the database or a false `--all-nodes-upgraded`. The audit event
`fleet.level_raised` says when, by whom and from what level. Start replicas of
the level it names. If that is not possible, restore a backup from before the
raise. Lowering the number by hand (`UPDATE schema_migrations SET
min_compatible = 1 WHERE number = <level>`) is safe only while nothing that
needs the level was written: no decision with `current = 2`.

A SQLite store has one process, held off by the lock file beside the
database. Keep it on a local disk: a network file system may not honour the
lock, and two processes would then share the store.

On Postgres, migration 0006 (identity) builds five indexes on `events` with
a plain `CREATE INDEX` inside its transaction: while it runs, writes to
`events` wait, and with them every write that records an event (uploads,
decisions, token and role changes); reads go on. The wait grows with the
number of events, so plan the upgrade to schema 6 for a quiet window on a
populated install. SQLite is not affected in the same way (one writer
already serialises its writes).

The client conformance harness (`conformance/client/scenarios/`: hold and
retry scenarios, and dated-snapshot scenarios) and the load suite
(`conformance/load/`) run with the tests and write their reports to
`target/tmp/conformance/`.

Repository types and `decide()` policies in Starlark are written with the
extension SDK in the binary (`openseat-registry ext new|golden|check`) and
its guide, `conformance/extension-kit/AUTHORING.md` (`openseat-registry ext
guide`). The golden-file kit runs against the Starlark stub, the native stub
through the `RepoType` adapter, a third-party sample type
(`conformance/extension-kit/sample/`) and a `decide()` sample; the recorded
API surface (`api-surface.json`) keeps changes within an api additive.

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
# HA, UJ-1 on both backends, load suite v2 and the blob criteria on S3
# also need a local S3-compatible service and an existing bucket (never a
# real cloud), e.g. SeaweedFS:
docker run -d -p 8333:8333 chrislusf/seaweedfs:3.97 server -s3 -dir=/data
curl -X PUT http://127.0.0.1:8333/registry-test
REGISTRY_TEST_S3_ENDPOINT=http://127.0.0.1:8333 AWS_ACCESS_KEY_ID=test \
  AWS_SECRET_ACCESS_KEY=test REGISTRY_TEST_POSTGRES_URL=… \
  cargo test -p registry-server --features test-fixtures --test ha --test uj1 --test load_ha
```

Release artefacts: `scripts/build-release.sh [--sign]`, then
`scripts/verify-release.sh target/dist [<public key>]` (`packaging/README.md`).

Licensed under Apache-2.0.
