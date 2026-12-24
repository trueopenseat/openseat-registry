#!/usr/bin/env bash
# Builds the static archive of the build runner for this host's own
# architecture (x86_64 or aarch64; never cross-built, E06 story 6.5):
#
#   openseat-registry-runner-<v>-<arch>-unknown-linux-musl.tar.gz
#       The binary, runner.toml.example, a systemd user unit, LICENSE and
#       NOTICE.
#
# scripts/build-release.sh calls it on x86_64; the CI job matrix-arm64 on
# an arm64 host, where it also runs the binary.
#
# Usage: scripts/build-runner-archive.sh [--skip-build] [--out <dir>]
#
#   --skip-build  Use the binary already in target/<triple>/release.
#   --out <dir>   Where the archive goes. Default: target/dist.
set -euo pipefail

die() {
    echo "build-runner-archive: $*" >&2
    exit 1
}

skip_build=0
out=""
while [ $# -gt 0 ]; do
    case "$1" in
    --skip-build) skip_build=1 ;;
    --out)
        [ $# -ge 2 ] || die "--out needs a directory"
        out="$2"
        shift
        ;;
    -h | --help)
        sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *) die "unknown argument '$1'; see --help" ;;
    esac
    shift
done
case "$(uname -m)" in
x86_64 | aarch64) TARGET="$(uname -m)-unknown-linux-musl" ;;
*) die "no runner is built for $(uname -m)" ;;
esac
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$(mkdir -p "${out:-$root/target/dist}" && cd "${out:-$root/target/dist}" && pwd)"
cd "$root"
version="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)"
[ -n "$version" ] || die "no version found in [workspace.package] of Cargo.toml"
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}"
export SOURCE_DATE_EPOCH="$epoch"

if [ "$skip_build" -eq 0 ]; then
    command -v musl-gcc >/dev/null || die "the static build needs musl-gcc (Ubuntu: musl-tools)"
    export "CC_${TARGET//-/_}=musl-gcc"
    cargo build --release --locked --target "$TARGET" -p registry-runner --bin openseat-registry-runner
fi
bin="$root/target/$TARGET/release/openseat-registry-runner"
[ -x "$bin" ] || die "$bin is missing; build without --skip-build"
reported="$("$bin" --version | awk '{print $NF}')"
[ "$reported" = "$version" ] || die "$bin reports version $reported, not $version; it is stale"
desc="$(file -b "$bin")" || die "file could not read $bin"
case "$desc" in
*"dynamically linked"*) die "$bin is not statically linked: $desc" ;;
esac
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
name="openseat-registry-runner-${version}-${TARGET}"
mkdir -p "$work/$name"
install -m 0755 "$bin" "$work/$name/openseat-registry-runner"
strip --strip-unneeded "$work/$name/openseat-registry-runner"
install -m 0644 packaging/runner.toml.example packaging/openseat-registry-runner.service \
    LICENSE NOTICE "$work/$name/"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$epoch" \
    -C "$work" -cf - "$name" | gzip -9 -n >"$out/$name.tar.gz"
echo "$out/$name.tar.gz"
