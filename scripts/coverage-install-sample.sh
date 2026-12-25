#!/usr/bin/env bash
# E06 story 6.3, the coverage report's high-risk check: "covered" means
# "installs". Reads the install sample of the coverage report (up to 50
# covered binaries of one target and R minor, a stable pick for the
# snapshot's date) and installs each binary in a clean container of the
# target's R image (one container per package, nothing installed before),
# from the repository's canonical binary path, then loads it. A package
# passes when it installed as the binary the registry serves (the
# installed DESCRIPTION's `Built:` line is the binary's: R did not build
# it again) and `library()` loads it. A binary that installed as served but
# does not load because the clean system lacks a runtime library it links
# (a system requirement of the package or of a dependency, which the build
# installed) is reported apart, as
# `needs_system_library`: what a user of a binary repository installs too.
#
# Usage:
#   OSR_TOKEN=<admin token> scripts/coverage-install-sample.sh \
#     --registry https://registry.example [--repo <org>/<repo>] \
#     --target ubuntu-24.04-x86_64 --minor 4.5 \
#     [--sample 50] [--engine podman|docker|host] [--image <ref>] \
#     [--sysreqs] [--out install-sample.tsv]
#
# --engine host installs into an empty library of this host's R instead of
# a container (for the tests, and hosts without an engine); it does not
# prove a clean system. --image defaults to Posit's R image of the target's
# distribution (rstudio/r-base:<minor>-noble for ubuntu-24.04-x86_64,
# posit/r-base:<minor>-<distribution> for the others); a container is only
# run on a host of the target's own architecture. Each sampled binary is installed
# from the repository the report names for it (the coverage report counts
# binaries of every active repository); --repo installs every one from that
# repository instead. The repository must be readable by the container
# without the admin token: a public repository, or a read token in the URL
# given as --registry (https://<user>:<read token>@registry.example).
#
# --sysreqs first installs, in each container, the system packages the
# binary's own build recorded (`provenance.sysreqs.packages`), with the
# target's package manager (apt-get; dnf with EPEL and CRB or PowerTools on
# Rocky Linux), as a user following the system requirements API would. The
# container then is not a clean one: the report's header says so, and `ok`
# means "installs and loads with its recorded system requirements". What
# was recorded is read from the repository's file list, so --repo must name
# the hosted or proxy repository that holds the binaries: a virtual one
# lists no files, and a binary its list does not hold is a failed row. An
# imported binary has no record of a build: it is installed as without the
# flag and counted apart, as `no_sysreqs_record`, not as `ok`. Not with
# --engine host, which it would change.
#
# Writes a TSV (package, version, ok|needs_system_library|failed, Built
# line or reason) to --out and stdout, ending with a `# summary:` line of
# the three counts; a needs_system_library row is "installed, load
# unverified": not a failure and not a confirmation. Exits 1 when a
# package fails or none is sampled. The report's JSON is read with jq.
set -euo pipefail

registry="" repo="" target="ubuntu-24.04-x86_64" minor="" sample=50
engine="podman" image="" out="install-sample.tsv" sysreqs=0
while [ $# -gt 0 ]; do
  case "$1" in
    --registry) registry="${2%/}"; shift 2 ;;
    --repo) repo="$2"; shift 2 ;;
    --target) target="$2"; shift 2 ;;
    --minor) minor="$2"; shift 2 ;;
    --sample) sample="$2"; shift 2 ;;
    --engine) engine="$2"; shift 2 ;;
    --image) image="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --sysreqs) sysreqs=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$registry" ] || [ -z "$minor" ] || [ -z "${OSR_TOKEN:-}" ]; then
  echo "need --registry, --minor and OSR_TOKEN (an admin token)" >&2
  exit 2
fi
case "$engine" in podman|docker|host) ;; *) echo "--engine: podman, docker or host" >&2; exit 2 ;; esac
command -v jq >/dev/null || { echo "jq is needed to read the report" >&2; exit 2; }
if [ "$sysreqs" = 1 ] && [ "$engine" = host ]; then
  echo "--sysreqs installs system packages: not with --engine host" >&2
  exit 2
fi
# The target's image and how its distribution installs packages ("$@").
dnf_install='{ rpm -q epel-release || dnf install -y epel-release; } && LC_ALL=C dnf --enablerepo=epel --enablerepo=BUILDER --setopt=install_weak_deps=False install -y "$@"'
case "$target" in
  ubuntu-*) install='apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"' ;;
  rhel-9-*) install="${dnf_install/BUILDER/crb}" ;;
  rhel-8-*) install="${dnf_install/BUILDER/powertools}" ;;
  *) echo "unknown target: $target" >&2; exit 2 ;;
esac
if [ -z "$image" ]; then
  case "$target" in
    ubuntu-24.04-x86_64) image="docker.io/rstudio/r-base:${minor}-noble" ;;
    ubuntu-24.04-*) image="docker.io/posit/r-base:${minor}-noble" ;;
    ubuntu-22.04-*) image="docker.io/posit/r-base:${minor}-jammy" ;;
    rhel-*) distro="${target#rhel-}"; image="docker.io/posit/r-base:${minor}-rockylinux${distro%%-*}" ;;
  esac
fi
if [ "$engine" != host ]; then
  arch="$(uname -m)"
  [ "$arch" != aarch64 ] || arch=arm64
  if [ "${target##*-}" != "$arch" ]; then
    echo "$target needs a host of its own architecture; this one is $arch (nothing is emulated)" >&2
    exit 2
  fi
fi

report="$(mktemp)"
trap 'rm -f "$report"' EXIT
if [ "$engine" != host ]; then
  # The image's own architecture, before anything runs in it.
  "$engine" image inspect "$image" >/dev/null 2>&1 || "$engine" pull --quiet "$image" >/dev/null ||
    { echo "cannot pull $image" >&2; exit 2; }
  has="$("$engine" image inspect --format '{{.Architecture}}' "$image")"
  [ "$has" != amd64 ] || has=x86_64
  if [ "$has" != "$arch" ]; then
    echo "$image is for $has, not $arch (nothing is emulated)" >&2
    exit 2
  fi
fi
curl -fsS -H "Authorization: Bearer $OSR_TOKEN" "$registry/api/v1/builds/coverage" -o "$report"
scale="$(jq -r '.ranking.scale // "fixture"' "$report")"
date="$(jq -r '.ranking.date' "$report")"
source="$(jq -r '.ranking.source' "$report")"
mapfile -t picks < <(jq -r --arg t "$target" --arg m "$minor" \
  '.targets[] | select(.target == $t) | .r_minors[] | select(.r_minor == $m)
   | .install_sample[] | "\(.package) \(.version) \(.repository)"' "$report" | head -n "$sample")
repos_of() { echo "$registry/${repo:-$1}/bin/linux/$target/$minor"; }

# What the repository says of one sampled binary, read page by page: a JSON
# object a line, {kind: built|imported, digest, packages}, for each published
# file of it (nothing when there is none; both kinds may be there, and one is
# served). A record of a build without its list of packages is an error.
records_of() { # records_of <org/repo> <package> <version>
  local cursor="" page url
  while :; do
    url="$registry/api/v1/orgs/${1%%/*}/repos/${1#*/}/files?package=$2&state=published&limit=500"
    page="$(curl -fsS -H "Authorization: Bearer $OSR_TOKEN" "$url${cursor:+&cursor=$cursor}")" || return 1
    jq -c --arg b "$target/$minor/$2_$3.tar.gz" --arg i "$target/$minor/imported/$2_$3.tar.gz" '
      .items[]
      | .artifact.digest as $d
      | if .artifact.filename == $b then
          {kind: "built", digest: $d, packages: (.provenance.sysreqs.packages
            | if type == "array" then . else error("no list of system packages") end)}
        elif .artifact.filename == $i then {kind: "imported", digest: $d, packages: []}
        else empty end' <<<"$page" || return 1
    cursor="$(jq -r '.next_cursor // ""' <<<"$page")"
    [ -n "$cursor" ] || return 0
  done
}
# Run in the container: the system packages named after the first four
# arguments, then the check.
with_sysreqs='check=$1 repos=$2 pkg=$3 ver=$4; shift 4
if [ $# -gt 0 ] && ! { '"$install"'; } >/dev/null 2>&1; then
  printf "failed\tits system requirements did not install: %s\n" "$*"; exit
fi
exec Rscript -e "$check" "$repos" "$pkg" "$ver"'

# One package: installed from `repos` into an empty library, compared with
# the binary served, loaded. Prints `ok<TAB><Built>` or `failed<TAB><why>`.
read -r -d '' check <<'RSCRIPT' || true
args <- commandArgs(TRUE); repos <- args[1]; pkg <- args[2]; ver <- args[3]
lib <- tempfile("osr-lib-"); dir.create(lib)
r <- tryCatch({
  install.packages(pkg, lib = lib, repos = repos, type = "source", quiet = TRUE,
                   dependencies = c("Depends", "Imports", "LinkingTo"))
  installed <- suppressWarnings(packageDescription(pkg, lib.loc = lib))
  if (!is.list(installed)) stop("not installed")
  tf <- tempfile(fileext = ".tar.gz")
  download.file(sprintf("%s/src/contrib/%s_%s.tar.gz", repos, pkg, ver), tf,
                quiet = TRUE, mode = "wb")
  ex <- tempfile(); dir.create(ex)
  untar(tf, files = sprintf("%s/DESCRIPTION", pkg), exdir = ex)
  served <- read.dcf(file.path(ex, pkg, "DESCRIPTION"))
  if (!"Built" %in% colnames(served)) stop("the file served is a source package (no Built field)")
  if (!identical(unname(served[1, "Built"]), installed$Built))
    stop(sprintf("built here (%s), not installed from the binary (%s)", installed$Built, served[1, "Built"]))
  suppressPackageStartupMessages(library(pkg, lib.loc = c(lib, .libPaths()), character.only = TRUE))
  sprintf("ok\t%s", installed$Built)
}, error = function(e) sprintf("failed\t%s", gsub("[\t\n]", " ", conditionMessage(e))))
cat(r, "\n", sep = "")
RSCRIPT

if [ "$engine" = host ]; then
  where="host R $(Rscript -e 'cat(format(getRversion()))')"
else
  where="$engine, $image"
fi
{
  echo "# install sample: $registry/${repo:-<the repository of each binary>}/bin/linux/$target/$minor ($where)"
  if [ "$sysreqs" = 1 ]; then
    echo "# --sysreqs: each container first got the system packages recorded with the binary's build; ok means it installs and loads with them, not on a clean system"
  fi
  echo "# coverage ranking: $source, $date ($scale scale); sampled: ${#picks[@]}; at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$out"
failed=0 needs=0 unknown=0
for p in "${picks[@]}"; do
  read -r pkg ver from <<<"$p"
  repos="$(repos_of "$from")"
  if [ "$engine" = host ]; then
    line="$(Rscript -e "$check" "$repos" "$pkg" "$ver" 2>/dev/null | tail -n 1 || true)"
  elif [ "$sysreqs" = 1 ]; then
    kind="" names=""
    if record="$(records_of "${repo:-$from}" "$pkg" "$ver")"; then
      if [[ "$record" == *$'\n'* ]]; then
        # A built and an imported one: the record is the served file's.
        digest="$(curl -fsS "$repos/src/contrib/${pkg}_$ver.tar.gz" | sha256sum | cut -d ' ' -f 1)" || digest=""
        record="$(jq -c --arg d "sha256:$digest" 'select(.digest == $d)' <<<"$record" | head -n 1)"
        [ -n "$record" ] || kind=unreadable
      fi
      if [ -n "$record" ]; then
        kind="$(jq -r .kind <<<"$record")"
        names="$(jq -r '.packages[]' <<<"$record")"
      fi
    else
      kind=unreadable
    fi
    if [ "$kind" = unreadable ]; then
      line="failed	its recorded system requirements could not be read"
    elif [ -z "$kind" ]; then
      line="failed	${repo:-$from} lists no such binary (a virtual repository lists none: name the one that holds it)"
    elif grep -qvE '^[A-Za-z0-9][A-Za-z0-9.+_:-]*$' <<<"${names:-none}"; then
      line="failed	a recorded system requirement is not a package name"
    else
      mapfile -t wanted <<<"$names"
      [ -n "$names" ] || wanted=()
      line="$("$engine" run --rm --network=host "$image" sh -c "$with_sysreqs" sh "$check" "$repos" "$pkg" "$ver" "${wanted[@]}" 2>/dev/null | tail -n 1 || true)"
    fi
  else
    line="$("$engine" run --rm --network=host "$image" Rscript -e "$check" "$repos" "$pkg" "$ver" 2>/dev/null | tail -n 1 || true)"
  fi
  case "$line" in
    ok*)
      if [ "$sysreqs" = 1 ] && [ "$kind" = imported ]; then
        unknown=$((unknown + 1)); line="no_sysreqs_record	${line#ok	}"
      fi ;;
    # Installed as served; the clean system lacks a library it links.
    failed*"cannot open shared object file"*)
      needs=$((needs + 1)); line="needs_system_library	${line#failed	}" ;;
    *) failed=$((failed + 1)); [ -n "$line" ] || line="failed	no answer" ;;
  esac
  printf '%s\t%s\t%s\n' "$pkg" "$ver" "$line" >> "$out"
done
# Story 6.3 review F429: three counts; a needs_system_library row is
# installed but its load is unverified: neither a failure nor confirmed.
ok=$(( ${#picks[@]} - needs - failed - unknown ))
echo "# summary: $ok ok, $needs needs_system_library (installed, load unverified), $failed failed of ${#picks[@]} sampled" >> "$out"
if [ "$unknown" -gt 0 ]; then
  echo "# $unknown rows no_sysreqs_record (imported: installed and loaded, but no record says what they need): not in the counts above" >> "$out"
fi
if [ "$needs" -gt 0 ]; then
  echo "# $needs rows installed but did not load for a missing system library: not confirmed (install the library in the container, load again, and keep the result with the evidence)" >> "$out"
fi
cat "$out"
if [ "${#picks[@]}" -eq 0 ]; then
  echo "no covered binary of $target R $minor to sample" >&2
  exit 1
fi
if [ "$failed" -gt 0 ]; then
  echo "$failed of ${#picks[@]} sampled binaries did not install" >&2
  exit 1
fi
