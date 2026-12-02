# Packaging and releases

`scripts/build-release.sh` builds every release artefact from one static
binary (`x86_64-unknown-linux-musl`, server and admin CLI in one):

| Artefact | For | Runs as |
|---|---|---|
| `openseat-registry-<v>-x86_64-unknown-linux-musl.tar.gz` | any x86_64 Linux | whoever starts it (`openseat-registry serve --data <dir>`) |
| `openseat-registry_<v>_amd64.deb` | Ubuntu 22.04, 24.04 | a systemd dynamic user (`DynamicUser=yes`), started on install |
| `openseat-registry-<v>-1.x86_64.rpm` | RHEL / Rocky Linux 8, 9 | a systemd dynamic user; enable and start it yourself |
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
them over as systemd credentials in a drop-in:

```ini
# /etc/systemd/system/openseat-registry.service.d/secrets.conf
[Service]
LoadCredential=db-url:/etc/openseat-registry/secrets/db-url
LoadCredential=admin-token:/etc/openseat-registry/secrets/admin-token
LoadCredential=blob-url-k1.key:/etc/openseat-registry/secrets/blob-url-k1.key
Environment=AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=…
```

and name them `/run/credentials/openseat-registry.service/<name>` in the
configuration.

## CI

- `ci.yml`, job `packaging` (every pull request): builds every artefact,
  signs them with a throwaway key generated in the job, verifies sums and
  signatures, and install-tests each one (the `.deb` under systemd on the
  runner, the `.rpm` in Rocky Linux 8 and 9 containers, the OCI image with
  docker, the static binary as the runner's user), checking each serves
  `/readyz` as a non-root user. It keeps the artefacts with the run and
  publishes nothing.
- `release.yml` (tags `v*`): builds the artefacts, signs them only when the
  release key secret exists (otherwise it says so in a notice and in
  `NOT-SIGNED.txt`), verifies them, and keeps them with the run. It does
  not publish a release; publishing is a person's step.

## Release signing (the project owner's step)

No release key exists in the repository or in CI until the owner adds one.
To add it:

1. Create the release key on a trusted machine, offline if you can, and
   decide who holds it and where its backup lives (record that in the
   project's decision log):

   ```sh
   gpg --quick-generate-key "OpenSeat Registry releases <releases@…>" ed25519 sign 2y
   gpg --armor --export <fingerprint> > openseat-registry-release-key.asc
   gpg --armor --export-secret-keys <fingerprint> > release-key.secret.asc
   ```

2. In GitHub, open the repository's **Settings → Secrets and variables →
   Actions → New repository secret** (or, better, an environment such as
   `release` with required reviewers, and add `environment: release` to
   the `artefacts` job) and add:
   - `RELEASE_GPG_PRIVATE_KEY`: the whole content of `release-key.secret.asc`;
   - `RELEASE_GPG_PASSPHRASE`: its passphrase, if it has one.

   Then delete `release-key.secret.asc` from that machine.

3. Publish `openseat-registry-release-key.asc` and its fingerprint where
   users fetch them (the website, the README), so they can run
   `scripts/verify-release.sh <dir> openseat-registry-release-key.asc` or
   `rpm --import` it.

4. Push a `v<version>` tag. The `release` run then shows no "not signed"
   notice, and its verify step checks every signature against the key's
   public half.
