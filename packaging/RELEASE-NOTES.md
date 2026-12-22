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
