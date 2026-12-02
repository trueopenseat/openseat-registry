#!/usr/bin/env bash
# Verifies release artefacts built by scripts/build-release.sh (story 1.4):
# every SHA-256 sum, and with a public key every signature — the detached
# GnuPG signature of each artefact and of SHA256SUMS, and the signature
# inside the .rpm. Exits non-zero on the first failure.
#
# Usage: scripts/verify-release.sh <dist dir> [<public key file>]
#
# Without a key only the sums are checked, and the directory must say it
# is not signed (NOT-SIGNED.txt). With a key every signature must be there
# and verify against that key alone (a fresh keyring and rpm database).
# Needs sha256sum; gpg and rpmkeys with a key.
set -euo pipefail

die() {
    echo "verify-release: $*" >&2
    exit 1
}

[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: verify-release.sh <dist dir> [<public key file>]"
dist="$(cd "$1" && pwd)"
key="${2:-}"
[ -z "$key" ] || key="$(cd "$(dirname "$key")" && pwd)/$(basename "$key")"
cd "$dist"
[ -s SHA256SUMS ] || die "no SHA256SUMS in $dist"
sha256sum --check --strict --quiet SHA256SUMS || die "a SHA-256 sum does not match"
mapfile -t files < <(awk '{print $2}' SHA256SUMS)
for f in "${files[@]}"; do
    sha256sum --check --strict --quiet "$f.sha256" || die "$f.sha256 does not match"
done
echo "verify-release: ${#files[@]} SHA-256 sums match"

if [ -z "$key" ]; then
    [ -f NOT-SIGNED.txt ] || die "no public key given, and the artefacts do not say they are unsigned"
    echo "verify-release: NOT SIGNED (NOT-SIGNED.txt); sums only"
    exit 0
fi
[ ! -f NOT-SIGNED.txt ] || die "a key was given, but the artefacts are not signed (NOT-SIGNED.txt)"
command -v gpg >/dev/null || die "verifying signatures needs gpg"
home="$(mktemp -d)"
trap 'rm -rf "$home"' EXIT
export GNUPGHOME="$home/gnupg"
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --import "$key" 2>/dev/null || die "cannot import the key $key"
for f in SHA256SUMS "${files[@]}"; do
    [ -f "$f.asc" ] || die "$f has no signature ($f.asc)"
    gpg --batch --status-fd 1 --verify "$f.asc" "$f" 2>/dev/null | grep -q '^\[GNUPG:\] VALIDSIG ' ||
        die "the signature of $f does not verify with $key"
done
echo "verify-release: $((${#files[@]} + 1)) detached signatures verify"
for rpm in *.rpm; do
    [ -e "$rpm" ] || continue
    command -v rpmkeys >/dev/null || die "verifying $rpm needs rpmkeys"
    mkdir -p "$home/rpmdb"
    rpmkeys --dbpath "$home/rpmdb" --import "$key"
    out="$(rpmkeys --dbpath "$home/rpmdb" --checksig "$rpm")"
    case "$out" in
    *"signatures OK"*) echo "verify-release: $rpm: $out" ;;
    *) die "$rpm: $out" ;;
    esac
done
