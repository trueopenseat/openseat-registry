#!/usr/bin/env bash
# Builds the release artefacts of OpenSeat Registry (story 1.4; spine
# Packaging; the Hub's scripts/build-release.sh pattern):
#
#   openseat-registry-<v>-x86_64-unknown-linux-musl.tar.gz
#       The static binary (server, admin CLI and the extension SDK,
#       `openseat-registry ext`, in one), LICENSE, NOTICE, README and
#       AUTHORING-EXTENSIONS.md (the SDK's authoring guide).
#   openseat-registry_<v>_amd64.deb
#       Ubuntu 22.04 and 24.04: the binary, a systemd unit running it as a
#       dynamic user, and an example configuration.
#   openseat-registry-<v>-1.x86_64.rpm
#       RHEL / Rocky Linux 8 and 9: the same files.
#   openseat-registry-runner-<v>-x86_64-unknown-linux-musl.tar.gz
#       The build runner (E06; story 6.1 review F70), static: the binary,
#       runner.toml.example, a systemd user unit, LICENSE and NOTICE. It
#       runs beside rootless podman on a build host, never in the server.
#   openseat-registry-runner-<v>-aarch64-unknown-linux-musl.tar.gz
#       The same for arm64 hosts, only with --runner-arm64: it is built and
#       run on an arm64 host (CI job matrix-arm64), never cross-built here.
#   openseat-registry-<v>-oci.tar
#       The OCI image (an OCI archive: `docker load`, `skopeo copy
#       oci-archive:…`), run as user 65532; its manifest digest is in
#       openseat-registry-<v>-oci.digest.
#
# Each gets a SHA-256 file beside it, and SHA256SUMS lists them all. With
# --sign each also gets a detached GnuPG signature (<file>.asc), SHA256SUMS
# gets SHA256SUMS.asc, and the .rpm carries an rpm signature. Without
# --sign the directory holds NOT-SIGNED.txt instead. The OCI image is
# signed through the signed digest list (arch-epic OQ-29, assumed).
#
# Usage: scripts/build-release.sh [--sign] [--skip-build] [--no-oci]
#                                 [--runner-arm64 <archive>] [--out <dir>]
#
#   --sign        Sign with the GnuPG key named by OPENSEAT_SIGNING_KEY (a
#                 key id or fingerprint in the default keyring). A key with
#                 a passphrase also needs OPENSEAT_SIGNING_PASSPHRASE_FILE.
#                 Fails at once if the key is not there.
#   --skip-build  Use the binary already in target/x86_64-unknown-linux-musl/release.
#   --no-oci      Leave out the OCI image (no docker buildx here).
#   --runner-arm64 <archive>
#                 Add this archive, made by scripts/build-runner-archive.sh
#                 on an arm64 host, to the sums and signatures.
#   --out <dir>   Where the artefacts go. Default: target/dist.
#
# Release builds never enable the `test-fixtures` feature (AD-23, AD-36):
# the script refuses a binary that registers the stub repository type.
# Needs cargo with the x86_64-unknown-linux-musl target, musl-gcc,
# dpkg-deb, rpmbuild, sha256sum, tar, gzip, strip and file; docker buildx for
# the OCI image; gpg and rpmsign with --sign.
set -euo pipefail

TARGET="x86_64-unknown-linux-musl"
DEB_ARCH="amd64"
RPM_ARCH="x86_64"

die() {
    echo "build-release: $*" >&2
    exit 1
}

sign=0
skip_build=0
oci=1
out=""
runner_arm64=""
while [ $# -gt 0 ]; do
    case "$1" in
    --sign) sign=1 ;;
    --skip-build) skip_build=1 ;;
    --no-oci) oci=0 ;;
    --runner-arm64)
        [ $# -ge 2 ] || die "--runner-arm64 needs a file"
        runner_arm64="$2"
        shift
        ;;
    --out)
        [ $# -ge 2 ] || die "--out needs a directory"
        out="$2"
        shift
        ;;
    -h | --help)
        sed -n '2,47p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *) die "unknown argument '$1'; see --help" ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# SIGNING. Asked for and impossible is an error before any work is done: a
# release must not come out unsigned because a variable was forgotten. The
# release key is the project owner's (packaging/README.md, "Release
# signing"); tests sign with a throwaway key.
gpg_args=(--batch --yes)
if [ "$sign" -eq 1 ]; then
    [ -n "${OPENSEAT_SIGNING_KEY:-}" ] ||
        die "--sign was given but OPENSEAT_SIGNING_KEY is not set. Set it to the id of the GnuPG key to sign with, or leave out --sign."
    command -v gpg >/dev/null || die "--sign needs gpg"
    command -v rpmsign >/dev/null || die "--sign needs rpmsign"
    gpg --batch --list-secret-keys "$OPENSEAT_SIGNING_KEY" >/dev/null 2>&1 ||
        die "gpg has no secret key '$OPENSEAT_SIGNING_KEY'"
    if [ -n "${OPENSEAT_SIGNING_PASSPHRASE_FILE:-}" ]; then
        [ -r "$OPENSEAT_SIGNING_PASSPHRASE_FILE" ] || die "cannot read OPENSEAT_SIGNING_PASSPHRASE_FILE"
        gpg_args+=(--pinentry-mode loopback --passphrase-file "$OPENSEAT_SIGNING_PASSPHRASE_FILE")
    fi
fi
# ---------------------------------------------------------------------------

if [ -n "$runner_arm64" ]; then
    [ -r "$runner_arm64" ] || die "cannot read $runner_arm64"
    runner_arm64="$(realpath "$runner_arm64")"
fi
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
for tool in cargo dpkg-deb rpmbuild sha256sum tar gzip strip file; do
    command -v "$tool" >/dev/null || die "'$tool' is needed and was not found"
done
if [ "$oci" -eq 1 ]; then
    docker buildx version >/dev/null 2>&1 || die "the OCI image needs docker buildx (or pass --no-oci)"
fi
[ "$(uname -m)" = "x86_64" ] || die "this script builds for x86_64 only; this machine is $(uname -m)"

version="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)"
[ -n "$version" ] || die "no version found in [workspace.package] of Cargo.toml"
control_version="$(sed -n 's/^Version: *//p' packaging/deb/control)"
[ "$control_version" = "$version" ] ||
    die "packaging/deb/control says version $control_version, Cargo.toml says $version"

out="${out:-$root/target/dist}"
work="$root/target/release-work"
rm -rf "$work"
mkdir -p "$out" "$work"
out="$(cd "$out" && pwd)"
rm -f "$out"/openseat-registry* "$out"/SHA256SUMS* "$out"/NOT-SIGNED.txt

# One time for every file in the archives, so that two builds of one
# commit differ only in what the compiler made different.
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
export SOURCE_DATE_EPOCH="$epoch"

# --- 1. the static binary ----------------------------------------------------
if [ "$skip_build" -eq 0 ]; then
    command -v musl-gcc >/dev/null || die "the static build needs musl-gcc (Ubuntu: musl-tools)"
    CC_x86_64_unknown_linux_musl=musl-gcc \
        cargo build --release --locked --target "$TARGET" -p registry-server --bin openseat-registry
fi
bin="$root/target/$TARGET/release/openseat-registry"
[ -x "$bin" ] || die "$bin is missing; build without --skip-build"
reported="$("$bin" --version | awk '{print $NF}')"
[ "$reported" = "$version" ] || die "$bin reports version $reported, not $version; it is stale"
# Each guard reads its command's whole output first: under pipefail a
# `cmd | grep -q` is false when grep exits early and cmd dies of SIGPIPE,
# which would skip the guard.
desc="$(file -b "$bin")" || die "file could not read $bin"
case "$desc" in
*"dynamically linked"*) die "$bin is not statically linked: $desc" ;;
esac
checked="$("$bin" check --data "$work/check")" || die "$bin check failed"
if grep -q '^#   stub ' <<<"$checked"; then
    die "$bin was built with the test-fixtures feature; release builds never are"
fi
install -m 0755 "$bin" "$work/openseat-registry"
strip --strip-unneeded "$work/openseat-registry"
artefacts=()

# --- 2. the static archive ---------------------------------------------------
name="openseat-registry-${version}-${TARGET}"
mkdir -p "$work/$name"
install -m 0755 "$work/openseat-registry" "$work/$name/openseat-registry"
install -m 0644 LICENSE NOTICE README.md "$work/$name/"
install -m 0644 conformance/extension-kit/AUTHORING.md "$work/$name/AUTHORING-EXTENSIONS.md"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
    -C "$work" -cf - "$name" | gzip -9 -n >"$out/$name.tar.gz"
artefacts+=("$name.tar.gz")

# --- 2b. the build runner's static archive -----------------------------------
runner_name="openseat-registry-runner-${version}-${TARGET}"
runner_args=(--out "$out")
[ "$skip_build" -eq 0 ] || runner_args+=(--skip-build)
scripts/build-runner-archive.sh "${runner_args[@]}"
artefacts+=("$runner_name.tar.gz")
if [ -n "$runner_arm64" ]; then
    # Built and run on an arm64 host: here only its name, its contents and
    # the binary's architecture are read.
    arm_name="openseat-registry-runner-${version}-aarch64-unknown-linux-musl"
    [ "$(basename "$runner_arm64")" = "$arm_name.tar.gz" ] ||
        die "$runner_arm64 is not $arm_name.tar.gz"
    mkdir -p "$work/runner-arm64"
    tar -xzf "$runner_arm64" -C "$work/runner-arm64" "$arm_name/openseat-registry-runner"
    desc="$(file -b "$work/runner-arm64/$arm_name/openseat-registry-runner")" || die "file could not read the arm64 runner"
    case "$desc" in
    *"dynamically linked"*) die "the arm64 runner is not statically linked: $desc" ;;
    *aarch64*) ;;
    *) die "the arm64 runner is not an aarch64 binary: $desc" ;;
    esac
    install -m 0644 "$runner_arm64" "$out/$arm_name.tar.gz"
    artefacts+=("$arm_name.tar.gz")
fi

# --- 3. the Debian package ---------------------------------------------------
pkg="$work/deb"
put() { # put <mode> <source> <path in the package>
    install -D -m "$1" "$2" "$pkg/$3"
}
put 0755 "$work/openseat-registry" usr/bin/openseat-registry
put 0644 packaging/openseat-registry.service usr/lib/systemd/system/openseat-registry.service
put 0644 packaging/registry.toml.example usr/share/openseat-registry/registry.toml.example
put 0644 NOTICE usr/share/doc/openseat-registry/NOTICE
cat >"$work/copyright" <<COPYRIGHT
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: OpenSeat Registry
Source: https://github.com/trueopenseat/openseat-registry

Files: *
Copyright: 2026 trueseat (https://github.com/trueseat) and contributors
License: Apache-2.0
 On Debian systems the full text of the Apache License, Version 2.0 is in
 /usr/share/common-licenses/Apache-2.0.
 .
 The binary is statically linked with musl and the Rust crates listed in
 Cargo.lock of the source, each under a permissive licence; see deny.toml.
COPYRIGHT
put 0644 "$work/copyright" usr/share/doc/openseat-registry/copyright
mkdir -p "$pkg/DEBIAN"
installed_kib="$(du -sk --exclude=DEBIAN "$pkg" | cut -f1)"
awk -v size="$installed_kib" '
    { print }
    /^Architecture:/ { print "Installed-Size: " size }
' packaging/deb/control >"$pkg/DEBIAN/control"
install -m 0755 packaging/deb/postinst "$pkg/DEBIAN/postinst"
install -m 0755 packaging/deb/prerm "$pkg/DEBIAN/prerm"
find "$pkg" -exec touch -h -d "@$epoch" {} +
deb="openseat-registry_${version}_${DEB_ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$pkg" "$out/$deb" >/dev/null
artefacts+=("$deb")

# --- 4. the RPM package ------------------------------------------------------
top="$work/rpm"
mkdir -p "$top"/{SOURCES,SPECS,BUILD,RPMS,SRPMS,BUILDROOT}
install -m 0755 "$work/openseat-registry" "$top/SOURCES/openseat-registry"
install -m 0644 packaging/openseat-registry.service packaging/registry.toml.example LICENSE NOTICE "$top/SOURCES/"
rpmbuild --quiet -bb packaging/rpm/openseat-registry.spec \
    --define "_topdir $top" \
    --define "version $version" \
    --define "_buildhost reproducible" \
    --define "use_source_date_epoch_as_buildtime 1" \
    --define "clamp_mtime_to_source_date_epoch 1" \
    --target "$RPM_ARCH" >/dev/null
rpm="openseat-registry-${version}-1.${RPM_ARCH}.rpm"
install -m 0644 "$top/RPMS/$RPM_ARCH/$rpm" "$out/$rpm"
if [ "$sign" -eq 1 ]; then
    # SIGNING, rpm. The signature lives inside the package.
    extra="--batch --no-tty"
    if [ -n "${OPENSEAT_SIGNING_PASSPHRASE_FILE:-}" ]; then
        extra="$extra --pinentry-mode loopback --passphrase-file $OPENSEAT_SIGNING_PASSPHRASE_FILE"
    fi
    rpmsign --addsign \
        --define "_gpg_name $OPENSEAT_SIGNING_KEY" \
        --define "_gpg_sign_cmd_extra_args $extra" \
        "$out/$rpm" >/dev/null
fi
artefacts+=("$rpm")

# --- 5. the OCI image --------------------------------------------------------
if [ "$oci" -eq 1 ]; then
    ctx="$work/oci"
    mkdir -p "$ctx/data"
    install -m 0755 "$work/openseat-registry" "$ctx/openseat-registry"
    certs=/etc/ssl/certs/ca-certificates.crt
    [ -r "$certs" ] || die "no CA bundle at $certs for the image"
    install -m 0644 "$certs" "$ctx/ca-certificates.crt"
    install -m 0644 packaging/oci/Containerfile "$ctx/Containerfile"
    # Review F12: the image carries the notices, as the packages do.
    install -m 0644 LICENSE NOTICE "$ctx/"
    image="openseat-registry-${version}-oci.tar"
    docker buildx build --quiet --platform linux/amd64 \
        --build-arg SOURCE_DATE_EPOCH="$epoch" \
        --label org.opencontainers.image.version="$version" \
        --label org.opencontainers.image.source=https://github.com/trueopenseat/openseat-registry \
        --label org.opencontainers.image.licenses=Apache-2.0 \
        --output "type=oci,dest=$out/$image,name=openseat-registry:$version,rewrite-timestamp=true" \
        -f "$ctx/Containerfile" "$ctx" >/dev/null
    # The manifest digest, for `docker pull …@sha256:` and the digest list.
    tar -xOf "$out/$image" index.json |
        sed -n 's/.*"digest" *: *"\(sha256:[0-9a-f]*\)".*/\1/p' | head -n 1 >"$out/openseat-registry-${version}-oci.digest"
    [ -s "$out/openseat-registry-${version}-oci.digest" ] || die "no manifest digest in $image"
    artefacts+=("$image" "openseat-registry-${version}-oci.digest")
fi

# --- 6. checksums, and signatures if asked -----------------------------------
cd "$out"
: >SHA256SUMS
for file in "${artefacts[@]}"; do
    sha256sum "$file" >"$file.sha256"
    cat "$file.sha256" >>SHA256SUMS
done
if [ "$sign" -eq 1 ]; then
    # SIGNING, detached. See the note at the top of this script.
    for file in "${artefacts[@]}" SHA256SUMS; do
        gpg "${gpg_args[@]}" --local-user "$OPENSEAT_SIGNING_KEY" \
            --armor --detach-sign --output "$file.asc" "$file"
        gpg --batch --verify "$file.asc" "$file" 2>/dev/null ||
            die "the signature of $file does not verify"
    done
else
    cat >NOT-SIGNED.txt <<NOTE
These artefacts are NOT SIGNED.

They were built without a release signing key (scripts/build-release.sh
without --sign). Their SHA-256 sums are in SHA256SUMS. A release is signed
with the project's GnuPG release key, supplied to the release workflow as
the secret RELEASE_GPG_PRIVATE_KEY; see packaging/README.md.
NOTE
fi

echo "Release artefacts in $out:"
for file in "${artefacts[@]}" SHA256SUMS; do
    echo "  $file"
    if [ "$sign" -eq 1 ]; then echo "  $file.asc"; fi
done
if [ "$sign" -eq 0 ]; then echo "Not signed (NOT-SIGNED.txt): run again with --sign and OPENSEAT_SIGNING_KEY for a release."; fi
