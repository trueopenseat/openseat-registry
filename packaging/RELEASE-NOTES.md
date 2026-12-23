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

### Known limitations

- **R binary builds that went dead are not retried on their own.** A
  `build` job whose runner infrastructure failed every attempt is queued
  again only when its source is planned again (a scheduled retry comes with
  the build scheduler). To retry one now, quarantine and then clear the
  source decision: clearing plans its builds again.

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
- **Julia: a General proxy's first sync is measured at fixture scale
  only.** Sync a new General proxy before clients use it.
- **Julia: shadowing in a virtual is a listing rule.** The virtual's
  registry leaves out a public package that stands in for a private one,
  but its bytes stay reachable by path to a client that has its tree hash.
