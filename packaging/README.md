# Packaging and releases

`scripts/build-release.sh` builds every release artefact of the registry
from one static binary (`x86_64-unknown-linux-musl`, server and admin CLI in
one), and the build runner's archives beside it
(`scripts/build-runner-archive.sh`, on a host of each architecture):

| Artefact | For | Runs as |
|---|---|---|
| `openseat-registry-<v>-x86_64-unknown-linux-musl.tar.gz` | any x86_64 Linux | whoever starts it (`openseat-registry serve --data <dir>`) |
| `openseat-registry_<v>_amd64.deb` | Ubuntu 22.04, 24.04 | a systemd dynamic user (`DynamicUser=yes`), started on install |
| `openseat-registry-<v>-1.x86_64.rpm` | RHEL / Rocky Linux 8, 9 | a systemd dynamic user; enable and start it yourself |
| `openseat-registry-runner-<v>-x86_64-unknown-linux-musl.tar.gz` | an x86_64 build host | an unprivileged user with rootless podman (`openseat-registry-runner run`) |
| `openseat-registry-runner-<v>-aarch64-unknown-linux-musl.tar.gz` | an arm64 build host | the same; built on an arm64 host and run there (`check`) by the CI job `matrix-arm64`, and taken from that run by `release.yml` (so no release is made while GitHub offers no arm64 runner) |
| `openseat-registry-<v>-oci.tar` | any OCI runtime | uid 65532, data in the volume `/var/lib/openseat-registry` |

Each artefact has a `.sha256` file, `SHA256SUMS` lists them all, and a
signed release adds `<file>.asc` and `SHA256SUMS.asc` (detached GnuPG
signatures) and an rpm signature inside the `.rpm`. The OCI image is
covered by the signed digest list: its archive is in `SHA256SUMS`, and its
manifest digest is in `openseat-registry-<v>-oci.digest`
(arch-epic OQ-29 is open; cosign can be added later without changing the
artefacts). `scripts/verify-release.sh <dir> <public key>` checks all of it.
Release builds never enable the `test-fixtures` feature; the script
refuses a binary that does.

The systemd unit (`openseat-registry.service`) runs `openseat-registry
serve` with no arguments: with no `/etc/openseat-registry/registry.toml`
every default applies (one process, SQLite and blobs under
`/var/lib/openseat-registry`, `127.0.0.1:8470`). For HA, see
`registry.toml.example`; files the configuration names (database URL,
admin token, blob URL keys) must be readable by the dynamic user, so hand
them over as systemd credentials in a drop-in. Every replica also needs a data
directory it can write (`--data`), with Postgres and S3 too: renders keep
temporary files in its `tmp`. A start that cannot write there is refused; a full
disk is only a warning in the log, and renders fail until there is space.

```ini
# /etc/systemd/system/openseat-registry.service.d/secrets.conf
[Service]
LoadCredential=db-url:/etc/openseat-registry/secrets/db-url
LoadCredential=admin-token:/etc/openseat-registry/secrets/admin-token
LoadCredential=blob-url-k1.key:/etc/openseat-registry/secrets/blob-url-k1.key
EnvironmentFile=/etc/openseat-registry/secrets/s3.env
```

and name them `/run/credentials/openseat-registry.service/<name>` in the
configuration. `s3.env` holds `AWS_ACCESS_KEY_ID=…` and
`AWS_SECRET_ACCESS_KEY=…` (with `blobs.s3.credentials = "env"`); make it
owned by root with mode 0600. Never put the keys in an `Environment=`
line: any local user can read those with `systemctl show`. On AWS,
`credentials = "instance"` needs no keys at all.

### S3 bucket: abort incomplete multipart uploads

Before the first replica starts, give the bucket a lifecycle rule that
aborts incomplete multipart uploads. A replica stages every upload under
`staging/` (below `blobs.s3.prefix`, if set) and writes large bodies as a
multipart upload; a crash in the middle leaves an incomplete multipart
upload, whose parts are stored and billed but appear in no listing. The
registry's staging sweep (`blobs.staging_ttl`, run by the scheduler)
removes completed staging objects only, so it never sees these: the
lifecycle rule is what removes them. A rule like this one (here for
`prefix = "prod"`; with no prefix use `"Prefix": "staging/"`, or an empty
`Filter` for the whole bucket, which is also safe):

```json
{
  "Rules": [
    {
      "ID": "abort-incomplete-multipart-uploads",
      "Status": "Enabled",
      "Filter": { "Prefix": "prod/staging/" },
      "AbortIncompleteMultipartUpload": { "DaysAfterInitiation": 1 }
    }
  ]
}
```

```sh
aws s3api put-bucket-lifecycle-configuration --bucket openseat-registry \
  --lifecycle-configuration file://lifecycle.json
```

`put-bucket-lifecycle-configuration` replaces the bucket's whole lifecycle
configuration: if the bucket already has rules, add this one to them. Keep
`DaysAfterInitiation` at 1 or more, so an upload in progress is never
aborted. S3-compatible services that support lifecycle rules (MinIO, Ceph
RGW, SeaweedFS and others) take the same rule through their own tools; on
one that does not, list and abort old multipart uploads under `staging/`
from time to time (`aws s3api list-multipart-uploads`,
`abort-multipart-upload`).

## Attestations (preview): the Sigstore trust root

PEP 740 attestation verification and npm provenance (`npm publish
--provenance`) are a **preview** in 1.0 (owner decision, ADR-006). They
stay a preview until an external security review is done. The Integrity
API marks every response with `x-openseat-preview: pep740-attestations`,
and npm's attestations endpoint (`/-/npm/v1/attestations/…`) with
`x-openseat-preview: npm-provenance`. To turn both off, set
`[attestations] enabled = false`. Uploads and `npm publish` requests that
carry attestations are then refused (`attestation.invalid`, reason
`disabled`), and no `provenance` is listed or served.

Turning the switch off (or on) changes what new renders list, not what
is already rendered. Index pages and packuments rendered before keep
pointing at provenance (an npm version's `dist.attestations`, a Simple API
file's `provenance`) until their package is rendered again (its next
upload, dist-tag or deprecation). Until then the link answers 404, and
`npm audit signatures` reports that package's attestation as missing.

npm provenance in this preview (code review 8.2): bundles from GitHub
Actions jobs, predicate `https://slsa.dev/provenance/v1`, Rekor `dsse`
entries (npm 11 and later; npm 12 is tested). npm 10 and earlier send
Rekor `intoto` entries, and a GitLab CI job sends an SLSA v0.2 statement:
both are refused (`attestation.invalid`, reasons `unsupported` and
`malformed`), and the refusal refuses the whole publish. Publish without
`--provenance` from those.

**Trusted publishing from GitHub Actions with npm.** This release exchanges
a job's OIDC id-token at `/oauth/token`; npm itself is given the result as
its token:

```yaml
permissions:
  contents: read
  id-token: write          # the job may request an id-token
steps:
  - uses: actions/setup-node@v4
    with: { node-version: 22 }
  - run: npm install -g npm@11   # provenance needs npm 11 or later
  - name: Exchange the id-token for a registry token
    run: |
      ID_TOKEN=$(curl -sS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=openseat-registry" | jq -r .value)
      TOKEN=$(curl -sS -X POST https://registry.example.org/oauth/token \
        -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
        -d subject_token_type=urn:ietf:params:oauth:token-type:id_token \
        --data-urlencode "subject_token=$ID_TOKEN" | jq -r .access_token)
      echo "::add-mask::$TOKEN"
      echo "NODE_AUTH_TOKEN=$TOKEN" >> "$GITHUB_ENV"
  - run: npm publish --provenance
    # .npmrc: registry=https://registry.example.org/<org>/<repo>/
    #         //registry.example.org/<org>/<repo>/:_authToken=${NODE_AUTH_TOKEN}
```

npm 11.5 and later, run with no token, try npm's own tokenless exchange
(`/-/npm/v1/oidc/token/exchange/package/{name}`), which this release does
not serve: give npm the token as above.

Verification is offline. It runs against a Sigstore `trusted_root.json`
pinned in the release, read from `tuf-repo-cdn.sigstore.dev` on 2026-12-21.
A Sigstore key rotation (Fulcio, Rekor or CT) makes every attestation signed
under the new keys fail as `certificate`, `sct` or `transparency_log`, so
keep the root current.

**Update procedure.** This replaces the pinned root without a release.

1. On a machine with network access, fetch the current root through TUF
   with sigstore-python, `python -m sigstore`: it refreshes it into
   `~/.local/share/sigstore-python/tuf/…/trusted_root.json`. Or take it
   from the
   [sigstore/root-signing](https://github.com/sigstore/root-signing)
   repository, `targets/trusted_root.json`, and check it against the
   signed TUF metadata.
2. Copy it to the host, for example
   `/etc/openseat-registry/sigstore-trusted-root.json` (readable by the
   service user).
3. Set `[attestations] trusted_root` to that path. Then run
   `openseat-registry check --config /etc/openseat-registry/registry.toml`.
   A root that does not load stops the check and the start
   (`config.invalid`).
4. Restart the service, replica by replica in HA. Every replica must read
   the same file.

**Age gauge and alert.** `registry.attestations.root_age` (seconds) is the
time since the root in use was pinned. That is the embedded root's pin
date, or the `trusted_root` file's modification time. Each process records
it once a minute.

- Alert when `registry.attestations.root_age` > **90 days** (7 776 000 s),
  and follow the procedure above.
- Also alert on a rise of `attestation.rejected` events with reason
  `certificate`, `sct` or `transparency_log` from uploads that used to
  pass: that is the sign of a rotation the root does not know yet.

An automatic TUF refresh is deferred (it would never run at upload time).

## Scanners: where they write

The OSV scanner in the server (`embedded = true`) keeps a copy of the file it
scans in `tmp` below the data directory, and unpacks its feeds under its
`db_dir`. It needs no `/tmp`. When it cannot write there, it scans nothing and
nothing is published unscanned: after five tries the job is dead, what waited
on it is quarantined with `lifecycle.scanner_unavailable`, and a file that
`serve_then_scan` had already served is served no more. The job's `last_error`
(`/api/v1/jobs`) and the log name the directory. A feed that cannot be fetched
is a warning in the log; with no data at all no scan starts, and the jobs wait.

An adapter that runs as a process of its own (`openseat-registry-adapter-osv`,
the GuardDog and SkillSpector adapters, the push bridge) keeps its copy in the
system's temporary directory. Give it a `/tmp` it can write, or name another
directory in `TMPDIR`, with room for the largest file. A container image
without one needs a volume or a tmpfs there.

## The scheduler: the lease, slow stores and stuck work

One process at a time is the scheduler: it holds a lease in the database
(`scheduler.lease_ttl`, 15 s), asks for it again every
`scheduler.renew_every` (5 s), and starts its housekeeping every
`scheduler.tick` (10 s). The requests for the lease run apart from the
work, and the work runs in parts that do not wait for each other. These
events in the log say that it falls behind:

| `event` | Level | Means | Look at |
|---|---|---|---|
| `scheduler.renew_slow` | warn | a request for the lease took longer than `renew_every` | the database: its latency, locks, free connections. Past `lease_ttl` the process stops its scheduler work until it gets the lease again |
| `scheduler.tick_behind` | warn | the part named in `lane` still runs from an earlier tick and is skipped this time (`running_ms` says for how long) | nothing after a long stop, when `lane` is `days` and `snapshot day closed` lines go on; otherwise the database, or for `staging` the blob store |
| `scheduler.renew_unanswered` | warn | the database did not answer a request for the lease within `lease_ttl`; the request is given up and another made | the database |
| `scheduler.stuck` | error | in the parts named in `lanes` not one operation ended for 60 s (the longer of six ticks and two `lease_ttl`; a part may take as long as it needs while its operations end). The process gives the lease up for two `lease_ttl` so that another can take over; one part makes it do so once an hour at most. In between, a process that has the lease keeps it, also when another one could do that part: its other parts go on. Logged again when it gets the lease back with work still stuck | **restart the process that logs it** if the part does not recover: that hands the lease to another one at once. Then look at what the part waits for: a lock or a long statement in the database, or the blob store for `staging` |

`lane` is one of `reap` (expired job leases), `days` (snapshot days),
`upkeep` (queue depths, the view cache), `decisions` (dead scans, holds,
exemptions, rescans), `queues` (proxy syncs, build rankings, imports),
`expired` (sign-ins and tokens) and `staging`; `lanes` can also name `build`
(the build sweeps).

## Limits: package documents

`[limits] max_package_doc` (default `64MiB`; `0B` is refused at load)
bounds every package's index documents, for every repository type: an
upload whose manifest would take its package's largest stored document
past it is refused `413 request.too_large`, detail `{limit, package}`, and
nothing is staged. An npm deprecation message (`npm deprecate`) or a new
dist-tag counts against it too. Existing PyPI, CRAN, Bioconductor and
Starlark repositories get the rule as well: raise it before upgrading if a
package's documents are larger.

`[limits] max_parsed_doc` (default `64MiB`; `0B` is refused at load) is
the memory a document from outside may take once it is parsed, about,
besides 16 times its own size (24 times for an R `PACKAGES` index and for
an HTML listing): npm packuments and publish documents, Python simple
pages, the listings of CRAN's archive and SBOMs. A few
megabytes of very small values can take hundreds once parsed, so a document
out of all proportion is refused before that: an upload with `400`, an
upstream's as `proxy.upstream_unreachable`, saying that it holds too many
values (or paragraphs, or links) for its size. Raise it if a real one is refused.

`[limits] max_upstream_files` (default `200000`, at least 1) is the most
files a proxied package may have upstream, for every repository type. Each
takes about 10 KB of memory while the package's page is read and rendered;
`ddtrace`, on PyPI, has 48,000. A package of more is refused as
`proxy.upstream_unreachable`, with a message that names this setting; a proxy
that knows the package from before goes on serving what it knows and logs a
warning. Projects of more than about 4,000 files also share the memory for
this work: each process reads and renders some 100,000 of their files at once
(a larger project alone), and the next one waits. Smaller packages never wait.

A package document (`npm publish`) holds its tarball in memory, base64 and
decoded (about 2.4 times `limits.max_upload`), so it takes one of the
`limits.max_concurrent_uploads` permits before its body is read, as a raw
upload does; over the limit the client is told to retry (`503
request.busy`, `Retry-After`).

## Packages left out of an index

A package whose index entry cannot be made (its repository type fails on
its upstream data) is left out of its repository's index until a render of
it succeeds; clients see the index without it and no error. For the
repository's admins, `GET /api/v1/orgs/{org}/repos/{repo}` then carries
`not_rendered`: the `count` and, for each of the first 1,000, `package`,
`error` and `since`. The gauge
`registry.index.packages_not_rendered{repo_type}` holds the number over all
repositories of a type, taken by the scheduler's housekeeping, and is 0
when none is left out: alert on anything above. Each package's render job
retries it, and one that gives up is a dead `index.render` job.

## Virtual repositories and a member's first sync

Once a proxy member's first sync has ended, the index of a virtual
repository over it is served only with that member. Until the virtual's
index has been rendered again, a read waits for the longest
`first_fetch.hold` of its members and is then answered `503
proxy.first_fetch_pending`. If that render always fails, reads of the
virtual's index keep failing with its error, where an earlier release
served the index from before, without the member. The error is on the
virtual's `index.render` job; taking the member out of the virtual lifts
it.

## Limits: npm audit

`npm audit` sends one bulk advisory request per project. `[limits]
max_audit_body` (default `4MiB` as sent), `max_audit_decoded` (`16MiB`
once gzip is decoded) and `max_audit_versions` (`10000`: at most that many
package names and that many versions) bound it; past them the request is
`413 request.too_large`, detail `{limit}`, which npm reports as an audit
endpoint error. Raise them for monorepo-sized lockfiles.
`max_concurrent_audits` (default `4`) are answered at once; another waits
for a permit, and one that has not finished within `audit_timeout`
(default `60s`, the wait included) is `503 request.busy` with
`Retry-After`. Zero values are refused at load.

A version the registry has no OSV verdict for is answered as a `low`
advisory `OPENSEAT-UNSCANNED-<name>@<version>` covering every version
(`*`), with an `npm notice` naming it. `npm audit` therefore exits 1 while
any audited version has no OSV verdict, which is every version where no OSV
adapter covers npm repositories; `--audit-level moderate` ignores the
markers (the notice stays). npm offers no fix for a marker
(`fixAvailable: false`), so `npm audit fix --force` never acts on one;
`npm audit fix` only re-resolves a flagged package within its declared
range, as npm does for any advisory. While a marker is listed for a name,
npm lists every installed version of that name under it and offers no fix
for a real advisory on the same name. Fetch the version through the
repository to get it scanned.

## Julia proxies

A `julia` proxy of a Pkg server (pkg.julialang.org serves General) is a
gated mirror of the upstream's registry, under the upstream's UUID and
name.

**Client egress is the gate's condition for Julia.** Pkg installs an
artifact the registry holds or refuses (`503 proxy.first_fetch_pending`,
`403 artifact.quarantined`) from the download URLs in the package's own
`Artifacts.toml`, which can name any host and are part of the tree-hashed
package, so the registry cannot remove them. When a fresh depot's first
`/registries` read fails (a `503` while a new proxy's first sync runs), Pkg
git-clones General from GitHub into it, and that copy's `repo` URLs give
every package a git fallback too. The one sound rule: **machines that run Pkg may
reach only the registry host** (an egress firewall or proxy that allows the
registry alone). Blocking `github.com` is not enough. Where clients can
reach other hosts, the registry still answers every path as its gate says,
but the client installs past it. If a Julia virtual or proxy has an
allowlist, include `artifact-*`, or every artifact is refused and goes to
that fallback. (PRD INV-4/INV-5 Julia qualifier, owner decision 2026-12-23.)

**Sync a new General proxy before clients use it.** Its first sync reads
the whole registry; at General's size it can outlast the 30 s hold (only
fixture scale is measured in 1.0; a General-scale run is a release gate).
It stores about 15,000 small objects: in a remote object store those writes
alone take 7 to 14 s by estimate. Two Julia proxies that never synced are
synced one after the other, also when one virtual repository lists both.
Read its `/registries` once, or wait for its first scheduled sync, before
pointing depots at it.

**Upgrade every node before Julia clients use a proxy.** Nodes of an
earlier build answer `404` for versions of a proxy that a newer one synced
(see the release notes).

**Serve Pkg over HTTP/1.1 end to end.** Pkg prints a failed download's
status line and never its body, so the registry puts the error code in the
HTTP/1 reason phrase (`HTTP/1.1 403 artifact.quarantined`). A TLS front
that negotiates HTTP/2 with clients, or a proxy that rewrites reason
phrases, leaves Pkg showing only `403 Forbidden`. The body is always the
plain-text code and message.

**One registry per proxy, pinned.** A proxy mirrors the first registry its
upstream's `registries` lists; each sync that sees more logs a warning with
the count and the registry mirrored, and records the count. The registry's
UUID is pinned at the first sync: a later upstream registry of another UUID
fails the sync (`julia.bad_registry` in the error's `detail.type_code`),
and what the proxy fetched stays served. To mirror another registry, create
another proxy. The name follows the upstream.

**A registry too large to read.** Whoever may create a proxy (an
administrator of its organisation) chooses its upstream, and a registry of
a few KB can stand for gigabytes: it names a dependency once for a range of
versions. So how much a registry may say is bounded. `[proxy] max_index`
(default `"2GiB"`) limits two things, about: what the entries of all its
versions come to in the store, and five times the text this server renders
of them. General of December 2026 comes to 0.9 GiB either way, from its own
server or from another OpenSeat. **A sync can take twice `max_index` in memory.** Of
registries made to cost as much as they can, a first sync took 1.0 to 1.3
times `max_index`, and a later one with the root's render after it 1.9
times (3.8 GiB at the default). That was before the registry was written
package by package, so a render takes less now. Where an upstream is not
trusted, set `max_index` to a third of the memory the server may use, or
less, and give the process a limit of its own. The registry's text lies in a
file without a name in `tmp` below the data directory (`--data`) while it is
rendered, one file for each render at work: up to twice the text, 0.3 GiB for
General. A registry past a limit fails the sync,
and the proxy goes on serving the last one it read, without
new versions; the `last_error` of its `proxy.sync` job (`/api/v1/jobs`, for
administrators of the installation) and the log name the limit. A higher
`max_index` raises every limit of a registry with it; a small machine whose
upstreams are small can lower it. One Julia registry is downloaded
and in memory at a time per process, until its first sync has rendered the
repository's root: the sync of another proxy waits in the queue, and asks
its upstream for nothing before its turn. `[proxy] index_timeout` (default
`"60s"`, from 1 s to 30 min) is how long a registry may take to arrive, so
that a slow upstream does not keep the others waiting. A link slower than
about 200 KiB/s needs more for General, whose registry is 12 MB. A registry
that takes longer fails the sync, whose error names the setting. Each
upstream that is slow, or means harm, can delay the other proxies' syncs by
up to `index_timeout` every time its own comes round. Let a
proxy sync before you create a proxy of it in the same installation: the
first sync of the outer one holds up the inner one's, and all others, for
the 30 s that a first read is held.

**What a fetched version lists.** A live view lists General's current
deps, compat and yank for every version, fetched or not, and keeps the
UUID and tree hash a fetched version's stored bytes have (a warning is
logged if General re-points it). A dated view lists, for a fetched version,
what General said when the proxy fetched it, not what it said on that day.

**Shadowing in a virtual is a listing rule.** A virtual's registry leaves
out a later member's package whose name or UUID an earlier member holds, so
Pkg resolves the private one. The virtual still serves that package's bytes
by path (`/package/{uuid}/{hash}`) to a client that got the hash
elsewhere: they are the proxy member's own gated public file. A depot that
adds General directly beside a private registry is not protected.

**Upstream tarballs the registry does not take.** Package and artifact
tarballs go through the same tree walk as uploads. A tree it refuses (two
paths differing only by case or Unicode normalisation, an execute bit for
group or others only, a hard link of another mode, a `.git` member) is
rejected once (`artifact.invalid`; the `decision.rejected` event's
`type_code` names the rule, such as `julia.bad_tarball`) and not fetched
again. Pkg would install some of these; a lenient upstream walk is planned.

**What a package names is recorded.** When a Julia package is uploaded or
fetched, the registry reads the artifacts its `Artifacts.toml` files (or
`JuliaArtifacts.toml`) name, at the root and in every directory below, and
stores them with it. This changes nothing that is served; a later version
uses it to refuse a package whose artifact is quarantined. For some
packages the answer is "cannot be known", and is stored as that:

- a file that cannot be read: not TOML, a link, or beyond the bounds for a
  whole package (1 MiB and 64 files, 4,096 artifacts, and limits on the
  number of values and entries);
- a package with a `.pkg/select_artifacts.jl`, with which Pkg can choose
  other artifacts. It is never run here.

A **hosted upload** is refused (`julia.bad_artifacts`) when its root file
cannot be read. That includes two forms Pkg accepts: a link in place of the
file, and a carriage return alone inside a quoted string. A proxied package
is served all the same. An artifact the package's code names in another way
(a hash in the source, a file of another name) is not seen.

After an upgrade the scheduler reads the packages stored before, one at a
time in the background (`links.scan` jobs). The log says
`links.backfill_done` at the end, with the number of files whose answer
stays unknown (`unreadable`, `dynamic`). `links.backfill_stuck` means that
some could not be read, for example because their blob is missing: look at
the dead `links.scan` jobs. They are tried again every hour, and the log
says so again only when the number changes.

**Artifact identifiers.** An artifact is stored as the package
`artifact-<tree hash>`, purl `pkg:julia/artifact-<tree hash>@<tree hash>`.
That purl is a registry-internal identifier, not a purl-spec `julia` purl
(which names packages, with a `uuid` qualifier): it appears in decisions,
events and scanner requests, and an SBOM built from the registry's records
carries it as it is. No public advisory feed names it, so an artifact is
quarantined by an operator or by a feed entry written for it. The OSV adapter
reaches Julia packages only with `julia = "Julia"` under
`[scanners.osv.settings.ecosystems]`.

## MCP server repositories: names, trust and the per-server window

An `mcp` repository serves MCP server metadata (`server.json`) to
MCP-Registry clients from `/{org}/{repo}/v0.1/servers`. Read these before
offering one to teams:

- **Namespaces are not ownership-verified.** The official MCP Registry
  checks that a publisher owns a name's namespace (GitHub OIDC or DNS). This
  registry does not: anyone holding `stage` on the repository may publish
  under any namespace, `io.github.<someone-else>/…` included. The
  repository's `stage` grant is the trust boundary, so grant it only to
  publishers you would let name any server; 1.0 ships with that rule
  (owner decision, 2026-12-23).
- **Names are case-sensitive.** `io.github.Acme/weather` and
  `io.github.acme/weather` are two servers, and `?search=acme` lists both;
  the registry neither lower-cases nor refuses upper case. A host rule that
  refuses a first upload whose case-folded name another server holds is
  scheduled before 1.0, or before the public MCP Registry is proxied,
  whichever comes first.
- **A name part never starts with `.`, `_` or `-`** (`io.github.acme/_x`
  is refused `mcp.invalid_name`), which the official pattern allows.
- **Each server lists its newest versions within a budget.** One server's
  API entries are rendered together, within about 150 000 JSON values and
  12 MiB (below the render limits): its newest versions, its latest always
  among them, at least about 148 versions of the largest `server.json`
  (32 KiB, 1 000 values) and thousands at typical sizes. Older versions
  leave `/v0.1/servers` and `/versions`, and `/versions/{version}` answers
  `404`; their blobs and decisions stay.
- **A render that keeps failing is visible.** A package render that fails
  every attempt ends as a `job.dead` event naming the repository and the
  package (`payload.kind` `index.render`, `payload.last_error`), counted by
  the `registry.jobs.dead{kind}` metric; the documents stay as they were.
  Alert on `registry.jobs.dead{kind="index.render"}` above zero.
- **The registry fetches nothing a `server.json` names.** The
  `registry.upstream.attempts` metric counts every outbound upstream
  request the registry attempts (one refused by its URL guard included);
  MCP uploads, scans and reads never move it.

## Agent plugin repositories: the git marketplace and the catalog bound

A `claude-code` repository (`repo_type = "agent-plugin"`) can also serve
its catalog as a read-only git marketplace: set `config.git_marketplace =
true` and add `<base>/{org}/{repo}/marketplace.git` in Claude Code. The
repository is generated from the stored `marketplace.json` (one commit per
catalog, no history; clients re-clone), and pushes are refused. Read these
before offering one:

- **Private repositories: the git marketplace lists, it does not
  install.** Git clones a private repository's git marketplace with a read
  token (`https://x:<osr_ token>@…` or `http.extraHeader`), but Claude Code
  (2.1.340) sends no credential when it downloads the plugin archives a git
  marketplace lists, so every install from it ends at `401`. Give users of
  a private repository the URL marketplace
  (`<base>/{org}/{repo}/.claude-plugin/marketplace.json`) with a
  `headersHelper` instead; the git marketplace installs fully for public
  repositories only (owner decision F391, 2026-12-23; re-tested at each
  pinned Claude Code release).
- **Clients.** The git view speaks git's smart HTTP protocol version 0
  without side-band and without `multi_ack` (clone, shallow clone with
  `--depth`, fetch). It is tested with the git command line 2.43 and with
  Claude Code 2.1.340, which runs the system `git`. Other git
  implementations (libgit2, JGit, go-git, and the IDE integrations and
  bots built on them) are untested and unsupported in 1.0.
  `--shallow-since` and `--shallow-exclude` are not offered.
- **A publication during a clone.** Git's smart HTTP is stateless: a
  client reads the advertised commit, then asks for it in a second
  request. When a catalog is published in between, the process that
  advertised the earlier commit still serves it, for 120 s after its
  last advertisement. A request routed to another process (a load
  balancer without session affinity) during a publication, or one made
  later, is answered `ERR upload-pack: not our ref <id>`, which git prints
  as `remote error`; running the clone or fetch again succeeds.
- **The catalog has a size bound.** `marketplace.json` stays within 5 MiB,
  Claude Code's largest catalog download. An upload adding a plugin to a
  catalog without room for one more entry is refused `413
  request.too_large`. When a catalog would still pass the bound (new
  versions that grow entries, uploads racing the render), it is made of
  the current entries that fit: entries that did not grow first, then
  grown ones, then new plugins. A plugin that does not fit is not listed
  (its versions stay published and downloadable), while removals (a
  quarantine, a yank, a deletion) are always written. Each such render
  logs an error and counts `registry.index.aggregate_oversize{repo_type}`,
  and each change of the set of plugins left out is recorded as the
  audit event `index.aggregate_oversize` (naming them; an empty list when
  every plugin is listed again): alert on either. A dated view of a day
  whose catalog would pass the bound answers not found.

## Build coverage report (OKR-2) and failure triage

E06 story 6.3. The registry reports, per enabled build target and R minor,
how many of the top N CRAN packages plus their dependency closure have a
binary (`GET /api/v1/builds/coverage`, admin), and every failed build with
its class and triage state (`GET /api/v1/builds/failures`). OKR-2 Passable
is at least 85 % on Ubuntu 24.04 x86_64 for the current R minor, with
untriaged failures below 3 % of attempted builds.

**The current R minor** is R's newest minor released as of the report, per
the release table (the one this release ships, or `[build] r_releases`),
whether or not the target has an image for it. A target without one lists
it with `configured: false` and nothing covered, and its OKR-2 verdict is
"not met": a new R release makes the verdict "not met" until its image is
added to `[[build.targets]]` and its builds are done.

**Fixture scale only in this release.** The tests run the report, the
triage, the evidence export and the install sample on fixtures (a recorded
cranlogs top 100 and its real 141-package closure). The reference run on
the real top 5,000 and the triage of its failures are the project owner's
pre-ship step (spine pre-ship gate "build coverage report"), below. A
report whose ranking names fewer than 5,000 packages (or `top` below
5,000) says "fixture scale" and gives no OKR-2 or counter-metric verdict
(`ranking.scale = "fixture"`, `passable: null`): it is not RC evidence.

**Upgrade order.** Upgrade the registries before their runners. A runner of
this release names each failure's rule (`failure.rule`), which a registry
of an earlier release refuses; the runner then posts the failure again with
the rule folded into its message (`runner.rule_refused` in its log), so
the failure is still recorded, but the registry shows no rule. A node of
an earlier release that plans builds on the migrated schema writes no
build subject; the retry sweep writes the missing ones each minute
(`build.subjects_filled` in the log).

### Importing the ranking snapshot

The denominator is a dated snapshot the operator imports; the registry
never fetches it. Two files, named in `registry.toml`:

```toml
[build.coverage]
ranking = "/etc/openseat-registry/coverage/top-2026-12-01.csv"
packages = "/etc/openseat-registry/coverage/PACKAGES-2026-12-01"
top = 5000
```

- `ranking`: the shape of `[cran.proxy] top_list` (one name per line, or a
  cranlogs CSV export `package,count`), most downloaded first, with two
  header lines the report shows: `# source: <where it comes from>` and
  `# date: YYYY-MM-DD`. The same file may serve as the proxy's top list.
- `packages`: CRAN's `src/contrib/PACKAGES` recorded on the same day. The
  closure (`Depends`, `Imports`, `LinkingTo`; base and recommended packages
  excluded) is computed from it, so the denominator is fixed for the
  snapshot. Names it does not hold (archived packages, Bioconductor ones)
  are listed under `closure.outside_index` and not counted.

Both are read at start: a missing, undated or empty file fails start-up
(`config.invalid`, key `build.coverage`). Replace them and restart to move
to a new snapshot. cranlogs serves the top 100 per request
(`https://cranlogs.r-pkg.org/top/last-month/100`); a top 5,000 comes from
the per-package counts of CRAN's download logs (`cranlogs` R package or the
RStudio mirror's daily logs), summed over the month. Write the source line
so a reader can redo it.

### The reference run (owner's step)

1. Enable the target and the R minors (`[[build.targets]]`, the current R
   minor among them), `ranked` in `[build] policy`, `ranked_top = 5000`,
   and a CRAN proxy. Import the snapshot above and point the proxy's
   `[cran.proxy] top_list` at the same ranking file. For the run, set
   `[build] ranked_source = "top_list"` and `ranked_prefetch = 5000`:

   ```toml
   [build]
   policy = ["hosted", "on_demand", "ranked"]
   ranked_top = 5000
   ranked_source = "top_list"   # the top list ranks, whatever the downloads
   ranked_prefetch = 5000       # fetch the whole top N in one day

   [cran.proxy]
   top_list = "/etc/openseat-registry/coverage/top-2026-12-01.csv"
   ```

   With `ranked_source = "top_list"` the ranked tier builds exactly the
   report's top N for the whole run (by default, `auto`, the proxy's own
   downloads rank once 30 days of them exist). If the top list cannot be
   read or names no package, that day's `build.rank` fails
   (`config.invalid`) and leaves the ranked requests as they were. Set both
   back after the run if the ranked tier should follow local demand.
2. Provide runner capacity: rootless podman hosts running
   `openseat-registry-runner` for the target's pool (packaging/runner.toml
   .example). `[build] max_concurrent` caps the builds at once,
   `daily_cpu_hours` the spend of ranked builds and of the backlog a pass
   queues ("Build targets"); hosted publications and on-demand requests are
   built past it (unset: no budget).
3. Wait for the day's `build.rank` (housekeeping queues it once a UTC day):
   it fetches up to `ranked_prefetch` ranked packages not yet held and
   plans each with its closure; the report's `ranked_tier` (and the
   evidence) shows each proxy's last ranking: its day, source, how many
   were ranked, not held and fetched. Follow `registry.build.coverage
   {target}` (the current R minor's share: the OKR-2 number),
   `registry.build.minor_coverage{target,r_minor}` (each configured
   minor's) and `registry.jobs.queue_depth{kind="build"}`; the run is
   complete when the queue is empty and the report's `not_yet_built` count
   stops falling. Watch the registry's log for `build.sweep_slow`: the
   dead-build retry and metrics sweep ran longer than its minute (or a
   pass was skipped while one still ran); note the durations it logs with
   the evidence. As an alternative to a large `ranked_prefetch`, have the
   top 5,000 held before the run (fetched through the proxy, for example by
   an `install.packages` of the ranking's names against it, or uploaded to
   a hosted repository built for the target). A package whose dependency
   closure exceeds 500 packages is not built (`build.closure_too_large` in
   the log) and counts as not covered.
4. Triage every failure (below) until untriaged failures are below 3 %.
5. Export the evidence and run the install sample (below); keep both with
   the release candidate.

### Failures and triage

A failed build has one class, from the runner's rules (versioned with the
runner: each failure names its rule as `<version>:<rule>`) or from how its
job ended:

| class | from |
|---|---|
| `system_requirement` | the distribution has no package of a system requirement; a missing header, library, pkg-config module or configure check in the log |
| `compile` | `R CMD INSTALL` failed otherwise, no binary, the directory or log limit |
| `dependency_blocked` | blocked by a dependency that failed or whose build ended without a result (never attempted: not counted as an attempted build), or a dependency missing in the build |
| `timeout` | the build passed its limit |
| `infrastructure` | the engine, the archive or the lease failed on every attempt (retried by the scheduler, never negative-cached) |

Each starts `untriaged`. An admin reads the evidence (the failure's
`message`, `rule` and build log digest) and records a note:

```sh
curl -fsS -H "Authorization: Bearer $TOKEN" "$REGISTRY/api/v1/builds/failures?state=untriaged&class=compile"
curl -fsS -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"note": "upstream: fails with gcc 13, reported"}' \
  "$REGISTRY/api/v1/builds/failures/<id>/triage"
```

The triage is audited (`build.failure_triaged`, with the class, rule,
note and the note it replaced). Two admins triaging the same failure at once
do not overwrite each other blind: the second is checked against the note
it read (409 `conflict.revision` if it kept changing). A misclassification
is corrected in the note; the rule it names is where the runner's rules
change. A build that fails again after a retry is a new failure, untriaged
again. `registry.build.untriaged_failures{target}` is untriaged failures of
attempted builds over attempted builds, without superseded failures. A
failure is superseded when it is of a version that a newer one replaced (a
newer version has a build on that target and R minor, built or not), or of a
build that another of the same source replaced: one planned later (a new
version of a `LinkingTo` dependency, a rebuild without a quarantined one), or
any on the image configured now where the failed one ran on an earlier image.
It is listed with `superseded: true` and counted in neither share.
The report's `failures.superseded` and the evidence give how many were
left out; `GET /api/v1/builds/failures?superseded=true` lists them.

Builds dead for `infrastructure` are queued again after `[build]
retry_after` (1 h), doubling per round up to `retry_max` (24 h). Rounds
are not capped (decision F427): a build that fails for infrastructure
every time is retried at most once a day, and each failure shows its
`retries`. A plan of another package that needs such a build does not queue
it earlier: that package is blocked until the retry. A retry keeps its
priority: `[build] daily_cpu_hours` holds back
the retries of ranked builds and of a pass's backlog once it is spent, never
those of hosted or on-demand builds. A build of a
target, R minor or image no longer configured is not retried (see "Build
targets"). The builds such a build blocked are
planned again until their plan has re-armed them (below).

Package failures are kept: such a build is not tried again until an input
changes. One of its inputs is its list of system requirements, resolved from
the `SystemRequirements` of the package and of every package it installs
(`Depends`, `Imports` and `LinkingTo`, directly or not: a runner installs
them from source). A failed build whose list is one it never failed with is
queued again, once per list, whatever its class: the log says
`build.failure_reopened` with both lists, the failure leaves the listing and
its `retries` counts the round. (Not a build whose binary was refused where
it was published: it built.) That happens when a dependency's new version
needs something else, after an upgrade that ships other rules, and, for
builds failed under a release that sent the package's own requirements only,
after the upgrade. Each failed build is compared by an internal job
(`build.examine`) that the sweep queues, at most 100 waiting at a time
(`build.failures_examined`). A job that went dead is queued again after
`retry_after`. Every failed build is compared again once a day, also one
that could not be compared (no repository wants it now, or a dependency is
yanked): that repairs what a node of an earlier release missed, as
when it handled a dependency's new version after a rollback. Nodes of an
earlier release do not take these jobs, so in a rolling upgrade failed
builds are compared by the upgraded nodes, and the last ones after every
node is upgraded. A build of a target or R minor not
configured now is compared when it is configured again. A failure that stays
keeps its triage note. Built binaries are never built again for this.

A comparison changes no other build. What a reopened build waits for keeps
its own priority, and one that died for infrastructure its own retries.

Reopened builds run at the priority of what wants them (one that a new
target, R minor or image had queued as backlog stays backlog): `max_concurrent`
holds for all of them, `daily_cpu_hours` holds back the ranked ones only
(hosted and on-demand builds go on past it and count in it).

A build blocked by one that was retried or reopened is planned again until
its plan re-arms it, at the priority it had, and what it waits for is raised
no further than that. While no plan does (nothing wants the build now, or it
cannot be planned), the re-plans back off from 5 minutes, doubling; after
eight there is one a day. So a build that can be planned again after a long
time is found within a day.

A runner keeps one local image per list of system requirements, now also for
the lists of whole closures, until its base image leaves the runner's
configuration: watch its disk.

### Rebuilds that did not take their place

The registry builds a binary again when what it was built from changes, and
the old one stays until the new one replaces it. The report's
`targets[].rebuilds` (and the evidence, under each target) counts the file
names, of any package and not only the ranked ones, whose rebuild did not
replace it, and lists 50 of each kind with repository, package and version:

| | the rebuild | what to do |
|---|---|---|
| `refused` | was built, and what is known of its bytes, or the repository's policy, does not let it in; `by_code` counts the reasons | nobody can approve it: an exemption or a change of the policy lets it in at the next plan of the package |
| `not_publishable` | was built with a version of a dependency that this repository does not publish (another repository does) | publish that version here, or leave it: the older binary stays served |
| `failed` | failed, and a quarantined dependency holds the binary meanwhile (`403 artifact.quarantined`) | triage the failure (`failure_id`). It ends with the quarantine cleared, a new version of the package or of a `LinkingTo` dependency, another image digest, another of the binary's dependencies quarantined, or a changed list of system requirements. Also when another repository started the rebuild |

A refusal is counted while the binary it was to replace is still there and the
image of the rebuild is configured, and, for a held binary, until the hold
ends. It is still counted when the rebuild is no longer wanted for another
reason, as when the `LinkingTo` version it was built with is yanked.
`not_publishable` can miss a name in that case too: after such a yank, when the
wanted build is older than the one served. `complete: false`: more than 5,000 names
of a target would have to be looked into, so the last two are at least what is
counted. The `r_minors[].missing` list gives a held package the reason
`rebuild_refused` (with the code), or `held` while there is nothing to build it
with; it no longer reads `built_with_other_dependencies`. A superseded
failure is no reason there: the build that replaced it is. The metrics do not
count any of this. The report reads every binary of the target, so ask for it
when you need it, not every minute.

### Lease losses

A build whose lease ran out (its runner died or could not heartbeat) is an
infrastructure attempt: `registry.build.infrastructure_attempts
{target,reason="lease_lost"}` counts those of the last 24 hours, and
`reason="runner"` the runner's own infrastructure failures, even when a
retry then built. The runner logs each heartbeat's round trip
(`runner.heartbeat_slow` past half its interval, `runner.heartbeat_unanswered`
without an answer) and, when a heartbeat is refused, the registry's reason
(`runner.lease_lost`, `reason` = `expired`, `fencing` or `ended`), which the
registry logs too (`jobs.heartbeat_refused`). Each heartbeat runs on its
own task: one answered after its interval still renews the lease, while
the next is sent on time; one older than the lease is dropped.

### RC evidence and the install sample

`GET /api/v1/builds/coverage?format=markdown` is the dated evidence: the
ranking source, date and files, the denominator, the current R minor
(its release day and the release table it comes from; "no image for the
current R minor on this target: OKR-2 Passable not met" when it is not
built), each proxy's last ranking (with "the ranked tier followed local
downloads, not the snapshot" when its source was not the top list), the
share per R minor against 85 %, the failures by class and triage state
against 3 % (and how many failures of superseded versions and builds are not
counted), every package without a binary with its reason, and the install
sample. Save it
as `build-coverage-<date>-ranking-<snapshot date>.md` with the release
candidate.

The install sample checks that "covered" means "installs": 50 covered
binaries per target and R minor, a stable pick for the snapshot's date
(each package's newest version with a binary), each installed in a clean
container of the target's R image from the binary path of the repository
the report names for it, and loaded:

```sh
OSR_TOKEN=$TOKEN scripts/coverage-install-sample.sh --registry "$REGISTRY" \
  --target ubuntu-24.04-x86_64 --minor 4.5 \
  --engine podman --out install-sample-4.5.tsv
```

`--repo <org>/<repo>` installs every sampled binary from that repository
instead. The container reads the repository without the admin token: for a
private repository give a read token in the registry URL
(`--registry https://reader:<read token>@registry.example`).

A package passes when it installed as the binary served (its installed
`Built:` line is the binary's: R did not build it again) and `library()`
loads it. Keep the TSV with the evidence; a failed row is a binary the
report counts as covered that does not install: triage it as a build
failure would be. A `needs_system_library` row installed as served but does
not load because the clean image lacks a runtime library it links (a system
requirement): what a user of the binary repository installs too; it is not
counted as failed, and it is not a confirmation either: the TSV's
`# summary:` line counts `ok`, `needs_system_library` ("installed, load
unverified") and `failed` rows. For the reference run resolve each
`needs_system_library` row by hand: install the library it names in the
container (or an `--image` with the target's runtime libraries) and load
it again, and keep the result with the evidence; state any row left
unresolved as unverified.

`--sysreqs` does the common case for you: each container first gets the
system packages recorded with that binary's build
(`provenance.sysreqs.packages`), as a user following the system
requirements API would install them. The TSV's header then says so, and
`ok` means "installs and loads with its recorded system requirements", not
"on a clean system". The requirements are read from the file list of the
repository that holds the binary: with `--repo` name a hosted or proxy
repository, never a virtual one, which lists no files (its rows fail). An
imported binary has no such record; its row is `no_sysreqs_record`, counted
apart and not as `ok`. Run the sample on a host of the target's own
architecture.

The container path (`--engine podman` or `docker`) is not exercised by CI
(the tests run `--engine host` and stub engines); run it once on a small
sample before the reference run.

## Build targets (E06 story 6.5)

A target is a distribution, a release and an architecture. The registry
knows eight: `ubuntu-24.04`, `ubuntu-22.04`, `rhel-9` and `rhel-8`, each
`-x86_64` or `-arm64`. The `rhel-*` targets are built on Rocky Linux 9 and
8 images, and their system requirements are Rocky's. Any other name is
`config.invalid`.

**What this version builds.** The registry plans, leases, checks and serves
all eight targets, and the runner builds them: system requirements are
installed with `apt-get` on Ubuntu and `dnf` on Rocky Linux, and every
result names the platform it ran on. What has been built is a fixture
closure of ten small packages, for R 4.5, on GitHub's hosted runners: on
the four x86_64 and the four arm64 targets, natively in rootless podman 4.9
(CI run 51827355598 of 2026-12-25, jobs `matrix-x86_64` and `matrix-arm64`;
each CI run builds it again), one of them with system libraries that only
its dependencies need. It is no reference build, and it says nothing
about your own hosts: no arm64 host but GitHub's has built anything. Build a few of your packages on a new
target before you enable it for users.

**More than one target.** Each enabled target multiplies the builds: every
package is built for it and for each R minor. Planning them is measured:
20,000 packages on eight targets and three R minors, 480,000 builds, on a
hosted CI runner (run 51949920702 of 2026-12-26; the builds
themselves were not run). It took 18
minutes on SQLite and 29 on Postgres, and a publication meanwhile waited at
most 0.2 s longer. Building them is not measured: enable one target after
another, and set `daily_cpu_hours`.

```toml
[build]
max_concurrent = 8

[[build.targets]]
name = "ubuntu-24.04-x86_64"
max_concurrent = 6
[build.targets.images]
"4.5" = "docker.io/rstudio/r-base@sha256:<hex>"

[[build.targets]]
name = "rhel-8-arm64"
enabled = false
[build.targets.images]
"4.5" = "docker.io/posit/r-base@sha256:<hex>"
```

**Images.** Pin the image of the target's own architecture, never a
multi-arch index: one digest belongs to one target and one R minor, and a
configuration that uses a digest twice is refused, disabled entries
included. Posit publishes both: `docker.io/posit/r-base:<minor>-<distro>` is
the index, and the same tag with `-amd64` or `-arm64` is the one to pin
(`noble`, `jammy`, `rockylinux9`, `rockylinux8`). The product ships no
digest: read yours from the registry you pull from, for example with
`skopeo inspect --format '{{.Digest}}'
docker://docker.io/posit/r-base:4.5-rockylinux9-arm64`. Do not change the digest of a target and R minor that already has
binaries. A new digest makes new cache keys, and a binary built under one
is not published over the file already there (until story 6.7).

**Caps.** `max_concurrent` of a target limits how many of its builds are
leased at once, under `[build] max_concurrent` of the installation. Set it
on a target whose queue would otherwise hold every slot.

**Pools.** A changed `pool` applies to builds queued from then on. Builds
that wait already stay in the old pool; switching the target off and on
again moves them.

**System requirements on Rocky Linux.** The runner enables EPEL
(`epel-release`, installed when the image lacks it) and CRB (Rocky 9) or
PowerTools (Rocky 8), whatever the image says of them, for the install, since the packages the rules name come
from them. The host must reach the Rocky and EPEL mirrors. When a package's
requirements exist but do not install together (EPEL and Rocky can be out of
step after a minor release), the build is retried as an infrastructure
failure whose message ends with what `dnf` said; it does not pause the
runner, as an unreachable mirror does.

Podman gives the host's proxy settings (`https_proxy` and the like) to the
package manager's container, which needs them. They are blanked in the layer
it leaves and never reach a build, which has no network; what the package
manager prints goes to the registry only after user names, passwords and
tokens are removed (`***`). The installed
versions are recorded with each binary (`provenance.sysreqs`, from `rpm
-qa`); the layer is recorded, not pinned, on every target.

**Architectures.** A runner starts only when its kernel, its podman and
every target in its configuration are of one architecture; there is no
switch for that. After each pull it also checks the image's, and a wrong
one ends the build as an infrastructure failure and stops the leasing of
that target and R minor until the runner is started again
(`runner.image_refused` in its log); its other targets go on. Give an arm64 host's token
the arm64 pools only. The registry does not rely on any of it. A result, built
or failed, names the platform it ran on (`provenance.engine`, for example
`podman 5.0.3, rootless, linux/arm64`), and a binary names its own. When
either is not the target's, the result is refused (`400
jobs.result_invalid`), nothing is recorded or published (a failure does not
enter the negative cache), and the build is retried as an infrastructure
failure. This version's runner always names its platform, on built and
failed results. A runner built before this version names none: its results
are refused for `-arm64` targets and accepted for `-x86_64` ones, where only
the binary's own platform is checked. So upgrade the runners before you
trust failures from a host whose configuration may be wrong. Emulated builds
are not supported.

A build refused this way fails with `last_error` `lease expired`, and it is
retried for as long as the runner is misconfigured. The cause is in the
registry's log (`build.platform_refused`, with the job and the runner) and
in the runner's (`jobs.result_invalid`): take the target out of that
runner's configuration.

**Switching a target off.** Set `enabled = false` (or remove the entry) and
restart. From the scheduler's first sweep:

- nothing new is planned, ranked, imported or retried for it;
- its builds that wait for a runner are cancelled: `dead`, with
  `last_error` `build.out_of_scope`, their number logged per target
  (`build.cancelled`). They are no failures and are not negative-cached;
- a build already running finishes, and its binary is published;
- every binary it has stays listed and served, and quarantines go on
  holding them;
- its coverage report row and its metrics are gone.

The same happens to an R minor removed from a target's images, and to
builds planned on an image digest that was replaced.

A tier taken out of `[build] policy` is different: nothing more is planned
for it, but builds it queued already stay queued (except the full sweep's,
below). A tier added applies to
what is asked for or ranked from then on. Hosted packages published while
`hosted` was out of the policy are not planned when it returns; switch a
target off and on to plan them.

**Switching it on again**, or adding a target or R minor, plans the
published packages again:

- in a hosted repository, every published package;
- in a proxy, the packages with a recorded request (on demand or ranked)
  for that target and R minor.

What is missing is built; what was built, or failed, is not built again.
One pass is made per change, in short runs (`build.scope` under `GET
/api/v1/jobs`), also after the upgrade to this version.

A package that was yanked, or in a repository that was read-only or
archived, is planned when it is unyanked or the repository is active again.
Setting a repository active plans every published package of the
installation once more.

Builds queued by this pass run after new publications and on-demand
requests and before ranked builds (priority 63). They count against
`daily_cpu_hours` and stop when it is spent. If hosted and on-demand builds
use the whole budget every day, or always hold every slot, the backlog does
not move: raise the budget or the cap until it has run. It is visible as
queued `build` jobs with priority 63. Every published version is planned,
not only the newest. A later plan of the package (the day's ranking, a
dependency published) can raise a backlog build to its tier's priority, 60
or 62; the budget does not stop it then. The retry of a build that blocked
it does not: it comes back as backlog.

A request names one target and one R minor. So a target or R minor that is
new to the installation has none yet, and the pass plans nothing for it in
a proxy. The proxy's ranked packages are requested for it by the next UTC
day's ranking, and any other package when a client first asks for its
binary there. The same holds for packages that enter a proxy's ranking
while the target is off.

**Rolling restarts and upgrades.** A switch is complete once every node runs
the new configuration. Until then a node with the old one may still plan for
the target; the new scheduler cancels it. A package published on a node that
has no target yet is still planned, by the node that schedules. Upgrade
every node before adding a target other than `ubuntu-24.04-x86_64`: an older
node refuses the configuration, and one that takes a runner's result does
not check its architecture. If an older node was the scheduler after a pass
had finished, packages published in that time have no build for the new
target. Nor has a package that an older node unyanked, or whose repository
an older node set active again. The same can happen to a package published
just as a paused scheduler with the old configuration comes back. Once every
node is upgraded and runs the new configuration, switch the
target off, restart, and on again to plan everything once more.

### The full sweep

Opt-in: with `sweep` in the policy, every package that a CRAN proxy's
upstream lists gets a build, not only what somebody asked for or a ranking
names.

```toml
[build]
policy = ["hosted", "on_demand", "ranked", "sweep"]
daily_cpu_hours = 200     # required with sweep
sweep_prefetch = 1000     # source files a UTC day and proxy
```

**What it covers.** The current version of each listed package (no archived
version), in every active CRAN proxy, on every enabled target, for the
current R minor and the two before it, where the target has an image. It
never sweeps a hosted repository: `hosted` builds everything there.

**How it goes.** Once a UTC day a walk (`build.full_sweep` under `GET
/api/v1/jobs`, one job a proxy) goes through the package names in short
runs, from the proxy's first index sync on. A package with no source here
yet has it fetched, and a later walk queues its builds: the next day's,
when this one is over by then. The job's `result` shows the last name
handled, `looked`, `queued`, the day's `fetched` and `left_out` (below). A
walk that is not over at midnight goes on. Restarting the
registry loses at most one run of it. A target or R minor added during the
day is swept from the next walk.

**How long a walk takes.** Not a day, at first. At most about 1,000 of its
builds wait for a target at once, so once the sources are held a walk goes
as fast as your runners build: on all of CRAN, weeks or months, as many days
as there are builds missing, divided by the builds a day of your targets. A
new version of a package the walk has passed waits for the next walk. When
little is missing, a walk is over within the day. Packages that must be
current sooner belong in the ranked tier.

**A target without a runner.** Each target has its own share of 1,000
waiting builds. One that has used it up is left out while the walk goes on
for the others, and is named in the job's `left_out`. The walk begins again
for it, the same day, once half its share is free. The registry logs
`build.sweep_target_full`, or, as a warning, `build.sweep_target_stuck` when
no runner took a build of the target in 24 hours; once a walk, and once a
day of a longer one. Then start its runner, or switch the target off. In the
coverage report its packages stay under `not_yet_built`, and
`registry.jobs.queue_depth{kind="build"}` does not fall. With every target
full the walk waits.

**What it leaves alone.** A binary that is there is not built again, a
failed build is not tried again (only one that died for want of a working
runner is, as everywhere: "Build coverage report"), and no package is built where an imported binary is
served. A new upstream version is a new build.

**What it asks of the upstream.** Nothing but the source files. Names come
from the index that the proxy syncs anyway. Each listed file is asked for
once, at most `sweep_prefetch` a day and proxy, as an ordinary fetch of the
proxy with its scan and its retries, after what users ask for. A file whose
fetch was given up is asked for again after seven days.

**What it costs the others.** Its builds have the last priority (68, after
ranked ones). While `max_concurrent` is above 1, one place is always left
free of them. Once builds have used three quarters of `daily_cpu_hours`, no
new one of the sweep starts. That keeps the last quarter for ranked builds
only as far as the sweep's running builds leave it: those started just
before go on, and can use up to `(max_concurrent - 1) x cpus x timeout`
more. With a budget not much larger than that, the sweep can use the
quarter, or all of the budget. Hosted and on-demand builds go on past the whole of
it. A build that runs is not interrupted for another: a runner host busy
with one is free again when it ends, at the latest after `timeout`. A
target's own `max_concurrent` has no place kept free.

**Storage.** Nothing here removes a binary. For each package version, each
target and each R minor the store gains at most one binary file and one row
each for the build job, its subject, its key, the artifact, its decision
and its place in the repository; one more per scanner for the verdicts, and
one per dependency in the closure for the key. Each source that was not
held adds its own file. So plan for

    listed packages x enabled targets x 3 R minors

binaries for the first sweep, and the same per new upstream version. Count
the packages with `grep -c ^Package:` on the upstream's `PACKAGES`, and
take the mean size of a binary from what your own targets have built: it
differs by target, and this document names no figure for it.

**Switching it off.** Take `sweep` out of the policy and restart. No new
walk starts, and the builds that only the sweep wanted and no runner has
yet are cancelled as for a target switched off: `dead`, `build.out_of_scope`,
no failure. A running one finishes. Builds another tier wants keep their
place, and what is built stays served. Files already asked for are still
fetched. **On again**, the walk begins from the first name and queues what
is missing, on the same day.

**Upgrades.** Upgrade every node first and add `sweep` to the
configuration afterwards: an earlier release refuses to start with it. While
nodes of both run, one of the earlier release that hands out builds does not
know the free place or the three quarters: there the sweep's builds take the
last place too, and stop at the whole budget, never past it. The walk itself
runs only on upgraded nodes. Nodes of different configurations: what a node
that still has `sweep` queues late is cancelled within a minute or so.

### Bioconductor releases

A package published in a Bioconductor release repository (repository type
`bioconductor`) gets binaries on each enabled target, listed in that
repository only, when its dependencies are in that repository. This is off
by default. Switch it on once every node runs this version ("Upgrading"
below):

```toml
[build]
bioconductor = true
```

- **Which packages.** The software tree (`bioc`) only. The packages of the
  other trees (`data/annotation`, `data/experiment`, `workflows`, `books`)
  are installed from source where a build needs them and get no binary.
- **Which dependencies.** Every dependency, and theirs, other than R's base
  and recommended packages must be published in the same release repository,
  in any tree. A package that needs one from CRAN is not built, and is not a
  failure: publish the dependency there, and the package is planned again.
  Most software packages of a real release depend on CRAN packages, so
  expect this often. `not_built` of the source's decision (`GET
  /api/v1/decisions/{id}`) names what is missing, with the reason
  `dependency_not_in_repository`. The coverage report counts these packages
  per release repository and lists the packages they lack, the most needed
  first. Story 6.6 lifts this limit.
- **Which R.** The release's own R minor (the repository's `r_minor`
  parameter), not the three minors CRAN packages get. A target without an
  image for that minor builds nothing for the release.
- **Hosted repositories** are built at the hosted tier. **Proxies** are built
  on demand, while `on_demand` is in `[build] policy`: anyone who may read
  the proxy and fetches a source causes its builds. They run in the backlog
  (priority 63): after hosted publications and CRAN's on-demand requests,
  before ranked builds. **Set `[build] daily_cpu_hours` to limit them.** Once
  the day's hours are spent they wait for the next day, as ranked builds do.
  With no `daily_cpu_hours`, only `max_concurrent` limits them: at the
  defaults (4 builds of 2 CPUs) up to 192 CPU-hours a day, and ranked builds
  wait behind them. Apart from that, a proxy makes at most about 10,000
  requests a UTC day, one per package version and target, and plans the rest
  after midnight. A package spends none while a dependency is missing.
- **Where they are.** Under
  `/<org>/<repo>/packages/<release>/bioc/bin/linux/<target>/<r-minor>/src/contrib/`,
  as `PACKAGES`, `PACKAGES.gz` and the files; in virtual repositories and
  dated views too. BiocManager and the repository's usual address keep
  serving sources. To install binaries, name the directory above
  `src/contrib` as one more entry of R's `repos`. Nothing chooses a
  binary by the client's user agent.
- **No sharing.** Each release, and CRAN, builds its own binary, even when
  two repositories hold the same source file: the dependencies differ. Two
  repositories of the same release and R minor share a build when both hold
  the package and every dependency it was built with.
- **No uploads.** An uploaded binary is refused (`cran.binary_as_source`),
  and binary import does not read Bioconductor.

Switching it on plans every package that the Bioconductor repositories
already hold, in the backlog (priority 63).

Switching it off again leaves CRAN's builds alone. Waiting builds are
cancelled, a running one finishes and is published, and every binary stays
listed and served, as for a target.

**Coverage report.** Its shares count CRAN packages only, so these binaries
are never covered or missing there. Releases have a section of their own
(`bioconductor`). While the switch is off it says `built: false`, and the
failure counts leave out the failed builds of releases; the list of failures
(`GET /api/v1/builds/failures`) still shows them. While it is on, the counts
include them.

**Upgrading.** Switch it on only when every node runs this version, and none
of an older version is paused. An older node cannot read these jobs, so it
takes no result of them and does not end them. But:

- it can publish a release's binary into a CRAN repository. This needs a
  node that stopped in the middle of publishing the binary, an older node
  that is the scheduler five minutes later, and a CRAN repository that holds
  the same source file and all the dependencies and has no binary of the
  package yet;
- it writes a release's listing without the binaries;
- if it is the scheduler, a package published then is not planned;
- a build that a runner leases from it fails, and is retried later;
- if it takes the comparison of a failed build with its system
  requirements, it ends it without comparing. The build is compared a day
  later.

To find a release's binary in a CRAN repository, look at the packages that
both hold. `GET /api/v1/decisions/{id}` of the CRAN repository's binary shows
`provenance.cache_key`: the key of a release's build ends in
`:bioc-<release>`. (An older scheduler that published such a file logged
`built binaries left staged were taken up again`.) It was built from the
same source and dependencies, but under the release's build. To remove it,
quarantine that decision (`POST /api/v1/decisions/{id}/quarantine`): it is
no longer listed or served, and the release's own file stays. The CRAN
repository does not build that version again for the target and R minor (a
file name keeps its first binary), so clients install it from source.

If an older node ran, also after a rollback to an older version, upgrade every
node, switch Bioconductor off, restart, and on again: the live listings
have the binaries again and what is missing is built. A dated view is
written once, when its day closes: one that an older node wrote keeps
lacking the binaries, and nothing repairs it.

## Binary import (E06 story 6.4)

Binaries can come from upstream sources as well as from the runners: other
OpenSeat registries, r-universe and Posit Public Package Manager (OQ-6).
Imported binaries are proxied artifacts: each passes the full gate (the
required adapters scan it, the policy decides) before it is listed, and
the gate audit counts its downloads by its own verdicts.

**In this release only `openseat` sources can be enabled.** The product's
legal review (OQ-6) of `r-universe` and `posit-ppm` has no recorded outcome
yet. Until a passing one is recorded, in a later release, a source of
either kind can be saved but not enabled, and is never asked for binaries,
even when it is already enabled in the database. Your own terms check does
not replace that review, and no setting overrides it.

**Sources.** An installation admin saves each source, then records its
terms check, then enables it:

```sh
curl -X PUT  $R/api/v1/builds/import-sources/hub -d '{"kind":"openseat","url":"https://hub.example/acme/cran"}'
curl -X POST $R/api/v1/builds/import-sources/hub/terms-check -d '{"outcome":"passed","reference":"LEGAL-42","kind":"openseat","url":"https://hub.example/acme/cran"}'
curl -X PUT  $R/api/v1/builds/import-sources/hub -d '{"kind":"openseat","url":"https://hub.example/acme/cran","enabled":true,"priority":10}'
```

`enabled: true` without a passed check answers `409
config.terms_check_missing` (`detail.source`, `detail.check: "terms"`). The
check states the kind and URL that were reviewed, and records them with the
caller, the time and the reference; when the stored source has another kind
or URL by then, it is refused `409 conflict.revision` and nothing is
recorded. A check holds only for that kind and URL: a save that changes either clears it (the source is
saved disabled; `enabled: true` with a new kind or URL is refused,
`detail.reason: "kind_or_url_changed"`). `failed` turns an enabled source
off. A kind whose product legal review is `not_recorded` or `failed` is
refused with the same code and `detail.check: "legal_review"`,
`detail.kind` and `detail.outcome` (the review's status), so the two
causes can be told apart. A source URL is `https://` (`http://` is
accepted only for a loopback host, a local fixture). Each save and check is
an audit event. `GET /api/v1/builds/import-sources` lists the sources and
the legal review status of each kind (release notes, "Source status").

**What is imported.** Each hour (or at once, `POST /api/v1/builds/imports`)
a `build.import` job of each active, public CRAN proxy asks the enabled
sources, lowest `priority` first, for the binaries of its current
published sources (each package's newest version that is not yanked and
that the upstream still lists) that have none, on each `[[build.targets]]`
target and R minor. One run of a repository goes at a time across
replicas (a named lease); before each index read and each file the run
checks again that the source is still usable and the repository still
public. No request to a source carries an artifact (INV-10): each is a GET
naming a public package version. A private repository is not imported for
at all in this release; this is a product choice, stricter than INV-10.
Where a source keeps them (the layouts are the documented or emulated
ones, not yet checked against the live services):

| kind | binary directory (under the source URL) |
|---|---|
| `openseat` | `bin/linux/<target>/<minor>/src/contrib/` (a repository URL, `https://host/<org>/<repo>`) |
| `r-universe` | `bin/linux/<codename>-<x86_64\|aarch64>/<minor>/src/contrib/` |
| `posit-ppm` | `latest/bin/linux/<minor>-<codename>[-arm64]/contrib/<minor>/` (a repository URL, `https://p3m.dev/cran`) |

`<codename>` is PPM's distribution name (`noble` for Ubuntu 24.04). An
index is read again with a conditional GET (`If-None-Match`,
`If-Modified-Since`). A registry marks the binaries it imported
(`OpenSeat-Origin: import` in its binary `PACKAGES`); another OpenSeat
registry imports only binaries built there, skipping marked entries. An
older or dishonest registry does not mark its entries: the installation's
own terms check of that registry covers this. An imported binary whose
`Built` platform names another arch than its target's is refused
`cran.binary_mismatch` (an empty platform, a package with no compiled
code, is accepted). The distribution cannot be read from the file: a
binary for another distribution in the right directory is not detected. Each file must match its index's `MD5sum`: a
mismatch (or bytes the type refuses) is refused and recorded with the
`MD5sum` asked (`GET /api/v1/builds/imports?outcome=refused`), and that
source is not asked for the file again while its index gives the same
`MD5sum`. An index entry with no `MD5sum`, or listed twice with different
ones, is skipped and logged (`build.import_unchecked`), never recorded. An
admin clears refusals with `DELETE
/api/v1/builds/imports?repository=<org>/<repo>[&filename=…][&source=…]`
(audited, `binary.import_reset`; an empty value is refused); imports are kept. A file whose source
sends no byte for `[build] import_stall` (default 60 s) is given up for
the run and asked again by the next; a source that fails to answer three
files in a row is left for that run, and the next source is asked. A run
ends early when the scheduler stops or its lease is lost, and its job then
runs again. At most `[build] import_max` files
(default 1000) a run; the next run takes the rest.

**Built and imported.** An imported binary is stored as
`<target>/<minor>/imported/<pkg>_<ver>.tar.gz` and served at the
binary's usual paths (`bin/linux/<target>/<minor>/src/contrib/…` and the
PPM-compatible ones). A built and an imported binary of one key (package,
version, target, R minor) are two stored names, and one rule decides which
the key serves (ruling F451): the one that became a member first is the
key's only binary, listed and served. The other is kept, published and
unlisted, and serves only after the first leaves membership through an
audited quarantine, rejection or purge. A yank or an unyank is no
departure: a yanked binary is unlisted, its path keeps its bytes, and the
other does not step in. A binary that left and is cleared comes back behind
the other. A hold on the first (a dependency
quarantined, its source quarantined) leaves the key with no binary:
nothing is listed for it, the binary and PPM paths answer the hold, and
clients of the source index install the source; the other does not step in. So the bytes at a served
path change only with an audited decision. An admin who quarantines one
binary of a key for its content should quarantine the other too, or the
source. An imported binary is listed and served only while the source of
its package and version in the repository is published or yanked (ruling
F452): with the source quarantined it answers `403 artifact.quarantined`
(`detail.reason: "source_quarantined"`), as a built binary does; it is
matched to the source by package and version only, and its bytes are gated
by their own verdicts. An imported file whose import record is missing (the
run died before writing it) is neither listed nor served; while its version
is current and a source still lists it, the next run fetches it again and
records it. An import that is not published leaves the PPM path
to serve the source. These names are never fetched from the CRAN
upstream: an imported binary is served with the upstream down. A dated
view lists and serves the key's binary of its day. A day's listing is
written once, when the day closes, and the gate on a dated download is
live, so the two can differ after a later quarantine or clear: a listed
binary, built or imported, may be refused, and an import left out while its
source was quarantined is served again at its dated path once that source
is cleared, without being listed. Removing a target or an
R minor from `[[build.targets]]` stops its imports, and leaves the binaries
already imported listed and served, as it does for built ones. A build is
not planned where the repository already serves an imported binary
(`build.import_skipped` in the log). The coverage report counts the binary
each key serves, with `by_origin` per R minor (`built`, `import:<source>`).

## CI

- `ci.yml`, job `packaging` (every pull request): builds every artefact,
  signs them with a throwaway key generated in the job, verifies sums and
  signatures, and install-tests each one (the `.deb` under systemd on the
  runner, the `.rpm` in Rocky Linux 8 and 9 containers, the OCI image with
  docker, the static binary as the runner's user), checking each serves
  `/readyz` as a non-root user. It keeps the artefacts with the run and
  publishes nothing.
- `release.yml` (tags `v*`): first runs the whole of `ci.yml` on the tagged
  commit (`workflow_call`); the signing job `artefacts` needs it, so a
  commit whose CI is red is never built for release or signed. The
  `artefacts` job runs in the GitHub environment `release`, so it waits
  for that environment's required reviewers and only it can read the key's
  secrets. It builds the artefacts, signs them only when the release key
  secret exists (otherwise it says so in a notice and in `NOT-SIGNED.txt`),
  verifies them, and keeps them with the run. It does not publish a
  release; publishing is a person's step.

## Release signing (the project owner's step)

No release key exists in the repository or in CI until the owner adds one.
To add it:

1. Create the release key on a trusted machine, offline if you can, and
   decide who holds it and where its backup lives (record that in the
   project's decision log). Make it an RSA key: the rpm of RHEL and Rocky
   Linux 8 (4.14) can neither import nor check EdDSA (ed25519) keys.

   ```sh
   gpg --quick-generate-key "OpenSeat Registry releases <releases@…>" rsa4096 sign 2y
   gpg --armor --export <fingerprint> > openseat-registry-release-key.asc
   gpg --armor --export-secret-keys <fingerprint> > release-key.secret.asc
   ```

2. Create the `release` environment, which the signing job of
   `release.yml` (`artefacts`, `environment: release`) runs in. Until it
   exists GitHub creates it on the first tag run with no protection, so
   create it before the first tag. In GitHub, open the repository's
   **Settings → Environments → New environment**, name it `release`, and:
   - tick **Required reviewers** and add the people who approve releases
     (at least one besides whoever pushes tags, and tick **Prevent
     self-review**), so every signing waits for a person's approval;
   - under **Deployment branches and tags**, choose **Selected branches and
     tags** and add the tag rule `v*`;
   - under **Environment secrets**, add:
     - `RELEASE_GPG_PRIVATE_KEY`: the whole content of
       `release-key.secret.asc`;
     - `RELEASE_GPG_PASSPHRASE`: its passphrase, if it has one.

   If either secret was added earlier as a repository secret (**Settings →
   Secrets and variables → Actions → Repository secrets**), delete it
   there once the environment secrets exist: a repository secret is
   readable by every workflow of the repository, an environment secret
   only by a job that runs in `release` after its reviewers approve.

   Then delete `release-key.secret.asc` from that machine.

3. Publish `openseat-registry-release-key.asc` and its fingerprint where
   users fetch them (the website, the README), so they can run
   `scripts/verify-release.sh <dir> openseat-registry-release-key.asc` or
   `rpm --import` it.

4. Push a `v<version>` tag. The `release` run first runs the CI suite on
   the tagged commit; when it passes, the `artefacts` job waits for a
   reviewer to approve it under **Actions → the run → Review
   deployments**. It then shows no "not signed" notice, and its verify
   step checks every signature against the key's public half.
