# Release notes

## 1.0 (unreleased)

### Preview

- **PEP 740 attestations (preview).** Attestations uploaded with a file are
  verified offline, at upload, against a pinned Sigstore trust root. They
  are served through the PyPI Integrity API and the Simple API
  `provenance` key, and SBOM sidecars can be attached to files. This is a
  preview until an external security review (ADR-006).
  `[attestations] enabled = false` turns it off. See README.md,
  "Attestations".
- **npm provenance (preview).** `npm publish --provenance` bundles are
  verified at publish by the same verifier and served at
  `/-/npm/v1/attestations/…` (`x-openseat-preview: npm-provenance`), under
  the same switch. GitHub Actions provenance from npm 11 and later only;
  see README.md, "Attestations".

### Changed

- **`limits.max_package_doc` (new, default 64 MiB) applies to every
  repository type.** An upload that would grow its package's index
  documents past it is refused `413 request.too_large`; npm deprecation
  messages and dist-tags count too. See README.md, "Limits: package
  documents".

- **`limits.max_parsed_doc` (new, default 64 MiB) bounds what a document
  from outside takes in memory.** An npm packument or publish document, a
  Python simple page, a listing of CRAN's archive, an SBOM or an R index
  that holds far more than its size suggests is refused before it is parsed, and so is a tarball
  with a sparse member or a name of more than 256 KiB. See README.md,
  "Limits: package documents".
- **`proxy.index_timeout` (new, default 60 s) bounds how long a Julia
  registry may take to arrive.** It was 30 minutes for each document. A link
  slower than about 200 KiB/s needs a longer one to go on syncing General
  after the upgrade: set it (at most `30m`) before, or the sync fails and
  the proxy goes on with the last registry it read. See README.md, "Julia
  proxies".
- **`limits.max_upstream_files` (new, default 200,000) bounds how many files
  a proxied package may have upstream**, for every repository type. See
  README.md, "Limits: package documents".
- **`npm audit` reports versions without an OSV verdict.** The bulk
  advisory API answers every audited version the registry has no OSV
  verdict for (not scanned, scanned only by another adapter, an unfetched
  proxy file) with a `low` advisory `OPENSEAT-UNSCANNED-<name>@<version>`
  covering every version (`*`) and an `npm notice`. So `npm audit` exits 1
  while any audited version has no OSV verdict, which is every version
  where no OSV adapter covers npm; `npm audit --audit-level moderate`
  ignores the markers and still prints the notice. npm offers no fix for a
  marker: `npm audit fix --force` never acts on one (`npm audit fix` only
  re-resolves within the declared range, as npm does for any flagged
  package). Get a version scanned by fetching it through the repository.
  The request limits are `[limits] max_audit_*`; see README.md, "Limits:
  npm audit".

- **The full CRAN sweep, opt-in.** `sweep` in `[build] policy` builds every
  package a CRAN proxy's upstream lists, on every enabled target for the
  current R minor and the two before it. It is off by default and refused
  (`config.invalid`) without `[build] daily_cpu_hours`. Its builds run after
  all others, leave one build slot and a quarter of the day's budget free,
  and never repeat a build that succeeded or failed. `[build]
  sweep_prefetch` (default 1000) bounds the source files it asks for a day.
  Storage grows by one binary for each package version, target and R minor,
  and nothing removes them. Taking `sweep` out of the policy cancels what
  only the sweep had queued. A first walk of all of CRAN takes weeks or
  months, as fast as the runners build. Upgrade every node before adding
  `sweep`. See README.md, "The full sweep".

- **A build that died for infrastructure keeps its backoff.** It was queued
  again at once by every plan of a package that depends on it. Now only the
  retry sweep queues it, after `[build] retry_after` and its doublings, and
  what depends on it is blocked until then.

- **Upgrade every node before Julia clients use a proxy.** A Julia proxy
  no longer stores a document for each version its upstream lists: it finds
  the file when a client asks for it. A node of an earlier build answers
  `404` for every version of a proxy that a new node synced first, and for
  versions listed since, until it is upgraded; Pkg then fails that install.
  Versions fetched before are not affected.
- **Every node needs a data directory it can write,** also with Postgres
  and S3. Renders keep temporary files in its `tmp`. A start with a data
  directory that cannot be written is refused and names it. The system's
  `/tmp` is not used for this; the OCI image has none.
- **The fleet floor: some features wait until older replicas are gone.**
  `openseat-registry fleet status` shows the replicas and what waits. SQLite
  and stores created by this version need no step. A Postgres store created
  by an earlier build needs one, once: stop every replica of that build (do
  not pause it) and run `openseat-registry fleet finalize
  --all-nodes-upgraded`. After the floor has risen the previous version no
  longer starts on the store. A Postgres replica that cannot read its
  database for 30 seconds now answers `503 fleet.node_stale` on every route.
  So does one that is left on a standby server, after up to 75 seconds: a
  fail-over must move the replicas to the new primary. A primary that is full
  or read-only is not such a case: the replicas go on serving what they can
  read.
  Before a rollback, take a `[fleet]` section out of the configuration: the
  previous version refuses it. See README.md, "The fleet floor".
- **An admin can quarantine a yanked file directly.** A yanked file still
  downloads by an exact version or a dated URL, but `quarantine` was
  refused for it (`409 lifecycle.invalid_transition`) until it was
  unyanked. It is now unyanked and quarantined in one step, which the
  audit log shows as two events, and a later `clear` yanks it again. This
  holds for every repository type.
- **The upgrade adds an index on `upstream_files`, and writes can wait
  while it is built.** It holds one entry per file a proxy has observed
  upstream. On Postgres, writes to that table wait until the migration has
  committed. If a replica of the previous build records an observation
  meanwhile, it waits holding a lock that every write with an audit event
  needs, so those writes wait too, on every replica. Reads go on. As a
  guide: the build took 3.7 s for 1 million rows (600 MB) on one
  development machine with Postgres 16; it depends on the disk and on how
  many rows there are. On SQLite the registry starts once it is built.
  With a large installation on Postgres, build it before the upgrade, while
  the previous build runs; the migration then finds it and builds nothing:

  ```sql
  CREATE INDEX CONCURRENTLY upstream_files_by_url
      ON upstream_files (repo_id, substr(url, 1, 512));
  ```

  Check that it is valid before you upgrade: `\d upstream_files` must not
  mark it `INVALID`. If it does, drop it and build it again. Otherwise
  upgrade at a quiet time.
- **A built R binary is judged by what is known of its bytes.** It is still
  published on its source's decision, with no scan of its own. But when the
  installation already has a verdict on the same bytes, from another
  repository for example, the policy of the repository it is published in
  judges them first. A malicious or denied binary is quarantined (an
  exemption, a clear or another policy releases it), and one that needs a
  review, or that the policy cannot judge, waits. Before, such a binary was published and served until its digest
  was evaluated again. The verdict of one required scanner is enough: the
  others, which are never asked to scan a built binary, are not waited for.
  Binaries published before the upgrade are checked by the scheduler, 200 a
  sweep, from its start; those the policy denies are quarantined (log event
  `decision.derived_judged`, audit event `decision.quarantined`). With one
  sweep a minute a pass over 60,000 such binaries takes about 5 hours, and
  they stay served until their turn. A node of the earlier release still
  publishes without asking; the next pass, an hour after the last one ended,
  finds what it published. While a binary is quarantined, clients of that
  repository install the source, its build is not repeated, and the coverage
  report counts the package as without a binary.
- **A built binary left unpublished is taken up again.** One whose
  publication was cut off is published by the scheduler within about 15
  minutes. One that cannot be (its source is not published, say) is named in
  the log at every pass, every 10 minutes (`build.binary_unpublished`).

- **R build targets are switched by configuration; enable one.**
  `[[build.targets]]` takes one of eight names: `ubuntu-24.04`,
  `ubuntu-22.04`, `rhel-9` or `rhel-8`, each for `x86_64` or `arm64`. More
  than one enabled target is not supported yet ("Known limitations" below).
  Each target has `enabled` and an optional `max_concurrent`.
  An image digest used for two targets or R minors is now refused
  (`config.invalid`). Queued builds whose target, R minor or image leaves
  the configuration are cancelled instead of waiting for good. When the
  configured targets grow, and on the first start of this version, hosted
  packages published before are planned again once: those published before
  builds were enabled get binaries then. In a proxy that covers only
  packages already requested for the target and R minor; a new target's
  ranked packages follow with the next day's ranking. The builds this
  queues run after new publications and on-demand requests and before ranked
  builds, count against `[build] daily_cpu_hours`, and do not move while
  hosted and on-demand builds use the whole budget or hold every slot. An
  unyanked package, and the packages of a repository set active again, are
  planned too. A result, built or
  failed, that names another architecture than its target's is refused and
  records nothing. This version's runner names its platform with every
  result; one that names none (an older runner) is refused for `arm64`
  targets only. See README.md, "Build targets".

- **The build runner builds Rocky Linux and arm64 targets.** On `rhel-*`
  targets it installs system requirements with `dnf` (EPEL, and CRB or
  PowerTools, enabled for the install). It reports the platform it runs on,
  and refuses to start when the host, podman and the configured targets are
  not of one architecture; an image of another architecture is never run.
  **A runner configured for another architecture's target, which started
  before, no longer does.** There is a static runner archive for arm64
  hosts. CI has built a fixture closure of ten packages for R 4.5 on each of
  the eight targets, on GitHub's hosted runners (run 51827355598,
  2026-12-25), one of them with system libraries that only its dependencies
  need; no reference build, and no build on another arm64 host, has run.

- **`coverage-install-sample.sh --sysreqs`** installs each sampled binary's
  recorded system requirements in its container first.

- **Binaries for Bioconductor release repositories.** A package published in
  a Bioconductor release repository gets binaries on each enabled target,
  listed in that repository only, when its dependencies are in that
  repository. They are built for the release's one R minor. The limit: only
  the software tree is built, and a package builds only when every package
  it depends on, directly or not, is published in its own release
  repository. One that needs a CRAN package is not built. Story 6.6 lifts
  this limit; the decision view and the coverage report say which packages
  wait for it. Off by default: switch it on with `[build] bioconductor =
  true` once every node runs this version. A node of an older version writes
  a release's listing without its binaries, and a dated view it wrote stays
  that way. In a rare case it also publishes a release's binary into a CRAN
  repository that holds the same source and dependencies; README.md says how
  to find and remove one. Switching it on also builds the packages published before. In a
  proxy, fetching a software package builds it. These builds run in the
  backlog: set `daily_cpu_hours` to limit them, since without it only
  `max_concurrent` does. See README.md, "Bioconductor releases".

### Fixed

- **The OSV scanner in the server works in the OCI image.** The image has no
  `/tmp`, which the scanner needed: it could not fetch its feeds, and every
  scan failed. Nothing was published unscanned. It writes below the data
  directory now, and a scan that cannot have its file says why.
- **R packages over a system library now build.** A runner installs a
  package's dependencies from source, but was told only the package's own
  `SystemRequirements`. So a package failed when one of its dependencies
  needs a system library that it does not declare itself (one that imports
  `xml2`, say), on every target whose image lacks the library, and the
  failure was kept as if it were the package's own. A build is now sent the
  system requirements of the package and of everything it installs.
  Affected builds were recorded as failed and are retried without action:
  the scheduler has each failed build compared once with the requirements it
  would be sent now (at most 100 a minute) and builds those whose list is
  new, whatever their recorded class, and then the packages they blocked.
  Each list is tried once, at the build's usual priority. Expect more builds
  after the upgrade: they stay within `[build] max_concurrent`, but
  `daily_cpu_hours` holds back ranked builds only. Reopened hosted and
  on-demand builds run past it, as such builds always do, and count in it.
  During a rolling upgrade nodes of the earlier release compare nothing and
  cannot take the comparisons of this one; what they still plan the old way
  fails and is compared afterwards. So the repair ends some time after the
  last of them is gone, once the failed builds left were compared and built.
  A comparison whose job went dead is asked for again after `retry_after`;
  every failed build is compared again once a day, also one that could not
  be compared before (its repository was read-only, or a dependency yanked).
  A comparison changes no build but the ones it reopens. So what a node of the earlier release handles after a rollback
  is repaired within a day of the next upgrade.
  Binaries already built are sound and
  are not built again; the provenance of one built before this release lists
  the package's own system requirements only, which is what was installed.
  Runners need no upgrade.
- **A Starlark script whose text nests more than 1000 deep is refused.** Such
  a script could end the server. It is refused like any script that does not
  parse, for a repository type and for a policy. What counts, and what to
  write instead of a very long `or`, `+` or `elif`, is in the extension
  guide (`openseat-registry ext guide`, "Rules that keep a type safe"). A
  stored type script that is refused at the start is replaced by the bundled
  one: this is logged and recorded, and the stored script is not tried
  again. See README.md, before "Workspace".

- **Julia: the artifacts a package names are recorded.** Nothing served
  changes. A hosted upload whose `Artifacts.toml` cannot be read is now
  refused (`julia.bad_artifacts`). Packages stored before the upgrade are
  read in the background. See README.md, "Julia proxies".

### Known limitations

- **Enable one R build target. More than one is not supported yet.**
  Planning the builds of 20,000
  packages on eight targets and three R minors, about 480,000 builds, was
  measured on an earlier build of this version. It
  did not end within the test's 5 hours: 124,200 builds were planned on
  Postgres and 270,360 on SQLite, more slowly the more there were. The
  longest commit took 4.7 s on Postgres and 1.6 s on SQLite, and a
  publication waits for it. Planning has been made faster since, and the
  test, which ran the scheduler's sweeps more often than the default
  settings do, corrected; at that size it has not been measured again. Serving packages does not depend on it.
- **A Starlark script can still end the server by the values it makes.** Two
  ways are known: a value nested tens of thousands deep that the script
  keeps or prints, and one very large allocation (`[0] * 2147483647`).
  Neither is stopped by the limits of an evaluation. Only an installation
  admin, or whoever writes the script files that the configuration names,
  can supply a script.
- **R binary builds that went dead for infrastructure are retried on a
  schedule** (`[build] retry_after`, default 1 h, doubling per retry up to
  `retry_max`, default 24 h). Such a build is never negative-cached; the
  builds it blocked (`build.blocked_by`, reason `job_ended`) are planned
  again and wait for it. A build whose infrastructure fails deterministically
  (a runner killed by the kernel on every attempt, say) is retried at most
  once a day for good (rounds are not capped): it shows as an
  `infrastructure` failure to triage, with its `retries`. Once
  `daily_cpu_hours` is spent, retries of ranked builds and of a pass's
  backlog wait; those of hosted and on-demand builds do not.
  Package failures (system requirement, compile, timeout, dependency) stay
  in the negative cache until an input changes: the source, the image, a
  `LinkingTo` package, or the list of system requirements of the package and
  its dependencies. A dependency fixed in its code alone, with the same
  requirements, does not retry its failed dependants.

- **A built R binary is replaced when what it was built from changes.** A new
  version of a `LinkingTo` dependency, another image digest for the target
  and R minor, or the quarantine of a dependency it was built with has the
  registry build it again and serve the new binary under the same file name,
  with a new checksum in `PACKAGES` and an audited `binary.superseded` event.
  A view dated before keeps the old one. Uploaded, proxied and imported files
  never change under their name. A rebuild of a binary that is served runs
  after every other build and inside `build.daily_cpu_hours`; one that a
  quarantine starts runs in the backlog's band, inside it too. Until the rebuild is there, or where no other version
  of the quarantined dependency exists, the held binary is refused (`403
  artifact.quarantined`), in the repository of the quarantine only. A rebuild that the policy
  refuses replaces nothing and is reported by one `binary.supersede_refused`
  event: nobody can approve it, an exemption or a change of the policy lets it
  in. A build is shared by all repositories that hold the source. Where another
  repository built one with a version of a dependency that yours does not
  publish, yours keeps the binary it has; for a held binary it builds its own.
  Once eight such rebuilds are of no use, the same event says so (reason
  `build.rebuilds_exhausted`). The exception is a rebuild that another
  repository, of any organisation, started and that fails: it is not built
  again for yours, whose binary stays held although your version might have
  worked. No event names your binary then; the coverage report does (below).
  What ends it: the quarantine cleared, a new version of the package or of a
  `LinkingTo` dependency, another image digest, another of the binary's
  dependencies quarantined (each asks for another build), or a changed list of
  system requirements (the failed build is tried again).
  A client that keeps an index it fetched before, or a lockfile that pins the
  checksum of a binary, sees a checksum mismatch after a replacement: it
  fetches the index again, or uses a dated URL, whose binaries do not change.

- **The build coverage report shows rebuilds that did not take their place.**
  `targets[].rebuilds` of `GET /api/v1/builds/coverage` counts and lists the
  file names whose rebuild was refused (`refused`, by reason), was built with a
  dependency version that the repository does not publish (`not_publishable`),
  or failed while a quarantined dependency holds the binary (`failed`). A
  package without a binary has two new reasons, `rebuild_refused` and `held`; a
  held one read `built_with_other_dependencies` before.
  **A failed build that another build of the same source replaced is now
  `superseded: true`** and left out of the untriaged share and of the
  attempted builds, as those of older versions are; nor is it given as the
  reason of a missing package. So these can change at the upgrade with no new
  build.

- **R build cost caps** (`[build]`): `policy` (`hosted`, `on_demand`,
  `ranked`; default all three), `ranked_top` (5000), `max_concurrent` (4),
  `daily_cpu_hours` (no budget by default) and `cpus` (2, each build's
  container limit and the unit the budget counts). Past the day's budget,
  ranked builds and a pass's backlog wait for the next UTC day; hosted and
  on-demand builds go on, retries included.
  The ranking reads the download aggregates once 30 days exist, before that
  the `[cran.proxy] top_list` file when one is configured (one name per
  line, or a cranlogs CSV `package,count`; an unreadable or empty file
  falls back to the downloads). On-demand builds count in the budget but
  are not stopped by it; `max_concurrent` and the daily cap on demand
  records bound them. With no `daily_cpu_hours` set, nothing limits the
  daily spend. The budget assumes each build is held to `cpus`: a runner
  whose engine has no cpu controller logs `build.cpus_unbounded` and the
  budget undercounts its builds. `max_concurrent` is one pool for every
  target and tier. With two `proxy.fetch` workers or more, one is kept for
  clients' first fetches.

- **The build coverage report and failure triage (OKR-2).** `GET
  /api/v1/builds/coverage` (admin) gives, per enabled target and R minor,
  the share of the top N CRAN packages plus their dependency closure with a
  binary and why each other package has none (`failed`, `blocked_by`,
  `rebuild_refused`, `held`, `built_with_other_dependencies`,
  `not_yet_built`); `?format=markdown` is
  the dated RC-evidence export. The denominator is an imported, dated
  snapshot (`[build.coverage] ranking`, `packages`, `top`): it is read at
  start and never fetched. Failed builds are classed (`system_requirement`,
  `compile`, `dependency_blocked`, `timeout`, `infrastructure`) by rules
  versioned with the runner (each failure names its rule) and triaged with
  a note (`POST /api/v1/builds/failures/{id}/triage`, event
  `build.failure_triaged`). The current R minor is R's newest released
  minor per the release table (shipped or `[build] r_releases`): a target
  without an image for it lists it `configured: false`, nothing covered,
  and its OKR-2 verdict is "not met" until the image is added and built.
  Metrics: `registry.build.coverage{target}` (the current R minor's share,
  0 without its image), `registry.build.minor_coverage{target,r_minor}`
  (each configured minor's), `registry.build.untriaged_failures`,
  `registry.build.failures` and `registry.build.infrastructure_attempts`
  (lease losses and runner failures of the last 24 hours, even when a
  retry then built). The untriaged share counts each package's newest
  version; failures of superseded versions and builds are listed
  (`superseded: true`, `?superseded=true`) and counted apart in the report and the evidence. The
  report and the evidence carry each CRAN proxy's last `build.rank`. The
  install-sample script ends with a summary of three counts (ok,
  `needs_system_library`: installed, load unverified; failed). A report
  over fewer than 5,000 ranked names is marked fixture scale and gives no
  verdict. See README.md, "Build coverage report". The OKR-2 reference run
  (top 5,000 on Ubuntu 24.04 x86_64) and its triage are the owner's
  pre-ship step; this release ships the tooling only.

- **Upgrade the registries before their runners.** A runner of this
  release names each failure's rule (`failure.rule`), which a registry of
  an earlier release refuses; in the wrong order the runner posts the
  failure again with the rule folded into its message (`runner.rule_refused`
  in its log), so the failure is still recorded but the registry shows no
  rule. A node of an earlier release that plans builds on the migrated
  schema writes no build subject; the retry sweep writes the missing ones
  each minute (`build.subjects_filled` in the log).

- **New `[build]` keys for the ranked tier.** `ranked_prefetch` (default
  100, 1 to 10,000) bounds how many ranked packages one daily `build.rank`
  fetches into a CRAN proxy; `ranked_source = "auto" | "top_list"`
  (default `auto`, story 6.2's rule) with `top_list` ranks by the proxy's
  `[cran.proxy] top_list` whatever the age of its downloads, and a list
  that cannot be read then fails the day's ranking (`config.invalid`)
  without pruning a ranked request. The OKR-2 reference run sets both
  (README.md, "The reference run"). Defaults change nothing.

- **R binaries can be imported from upstream sources (E06 story 6.4,
  OQ-6).** An installation admin saves import sources through
  `/api/v1/builds/import-sources`: another OpenSeat registry
  (`openseat`), r-universe (`r-universe`) or Posit Public Package Manager
  (`posit-ppm`). A source is enabled only once a passed terms check is
  recorded for it (who, when, reference, and the kind and URL reviewed:
  `POST …/{name}/terms-check`, refused `409 conflict.revision` when the
  source has others by then);
  enabling one without it is refused `409 config.terms_check_missing`, a
  failed check turns it off, a check holds only for the kind and URL it
  was made for, a kind whose product legal review has no recorded passing
  outcome cannot be enabled (see "Source status in this release"), source
  URLs are `https` only, and every change is an audit event
  (`import_source.saved`, `import_source.terms_checked`). An hourly
  `build.import` of each public CRAN proxy (one at a time across replicas)
  fetches the binaries its current published sources lack on the
  configured targets, checks each against the source's `MD5sum` (a
  mismatch is refused and not asked again while the index gives the same
  checksum: `binary.import_refused`; an entry with no checksum is skipped;
  an admin clears refusals with `DELETE /api/v1/builds/imports`, audited
  `binary.import_reset`) and stages it through the full gate: required
  scans, policy, never basis `derived`. Of a built and an imported binary
  of the same package, version, target and R minor, the one that became a
  member first is the only one listed and served; the other is kept,
  unlisted, and serves only after the first leaves membership through an
  audited quarantine, rejection or purge (a yank or an unyank changes
  nothing). A hold on the first leaves the
  key with no binary (clients install the source); the other does not
  step in. An import is listed and served only while the source of its
  package and version is published or yanked (a quarantined source:
  `403 artifact.quarantined`, reason `source_quarantined`). Imported
  binaries carry `OpenSeat-Origin: import` in the binary `PACKAGES`, and
  an `openseat` source's marked entries are not imported. An imported
  binary built for another arch is refused `cran.binary_mismatch`.
  Private repositories are not imported for (a product choice, stricter
  than INV-10). The coverage report counts the binary each key serves and
  breaks its share down by origin (`by_origin`). New keys `[build] import_max` (default 1000 files a run)
  and `[build] import_stall` (default 60 s: a file that sends no byte for
  that long is given up for the run).
  See README.md, "Binary import".

  **Source status in this release.** Any source without a passed check
  ships disabled; this release ships no source configured. The product's
  legal review of each kind (OQ-6), as the code records it
  (`registry_build::import::LEGAL_REVIEWS`, shown by `GET
  /api/v1/builds/import-sources`):

  | kind | legal review | shipped |
  |---|---|---|
  | `openseat` | `not_required` | disabled until an installation records its terms check of that registry |
  | `r-universe` | `not_recorded` | disabled, and cannot be enabled: the legal review (OQ-6) has no recorded outcome yet |
  | `posit-ppm` | `not_recorded` | disabled, and cannot be enabled: the legal review (OQ-6) has no recorded outcome yet |

  **`r-universe` and `posit-ppm` sources cannot be enabled in this release.**
  Until the project owner records a passing legal review of a kind, enabling
  a source of it is refused `409 config.terms_check_missing`
  (`detail.check: "legal_review"`), and one already enabled in the database
  is not asked for binaries. An installation's own terms check does not
  change that, and there is no setting that does. `openseat` sources are
  not affected.

- **The build sweeps run off the scheduler's loop.** The dead-build retry
  and the build metrics run on their own task, one pass at a time, so a
  slow pass cannot hold the scheduler's lease renewal; each pass logs its
  duration (`build.sweep`, debug) and `build.sweep_slow` warns when one
  ran longer than its minute or a pass was skipped.

- **A release can be half-published.** An attestation that fails verification
  refuses the one upload request that carried it, never the whole release.
  twine sends one request per file, wheels first, and stops at the first
  refusal. So if a later file of a release fails, the files uploaded before
  it stay published (versions are immutable). Atomic multi-file publish
  needs PEP 694 upload sessions, which are planned after 1.0.
- Attestation binding accepts GitHub Actions (github.com) and GitLab CI
  (gitlab.com) trusted publishers only. GitHub Enterprise Server and
  self-managed GitLab are refused with reason `publisher`.
- **npm 10 provenance is refused.** `npm publish --provenance` from npm
  9.5–10.x (the npm Node 20 and 22 LTS ship) signs with Rekor `intoto`
  entries, which this release does not verify: the whole publish is refused
  `400 attestation.invalid` (reason `unsupported`), with a hint to upgrade
  npm to 11 or later or to publish without `--provenance`.
- Only Rekor v1 `dsse` transparency entries are verified. Rekor v2 entries
  and RFC 3161 timestamps are refused with reason `unsupported`.
- **Julia: the gate holds only for clients that can reach the registry
  alone.** Pkg installs a held or quarantined artifact from its
  `Artifacts.toml` download URLs, and git-clones General from GitHub when a
  fresh depot's first `/registries` read fails. Limit the egress of
  machines that run Pkg to the registry host, and include `artifact-*` in
  any Julia allowlist. See README.md, "Julia proxies".
- **Julia: a General proxy's first read can wait past its hold (30 s).**
  On a registry generated at General's size (GitHub's `ubuntu-24.04` runner,
  release build, one run each, December 2026) the first sync took 28.8 s on
  SQLite, 29.3 to 31.4 s on Postgres and 48.9 s on Postgres with S3, and the
  first answer through a virtual 55 to 92 s. Sync a new General proxy, and
  read a virtual over it once, before clients use them.
- **Julia: shadowing in a virtual is a listing rule.** The virtual's
  registry leaves out a public package that stands in for a private one,
  but its bytes stay reachable by path to a client that has its tree hash.
