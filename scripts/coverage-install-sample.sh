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
#     [--out install-sample.tsv]
#
# --engine host installs into an empty library of this host's R instead of
# a container (for the tests, and hosts without an engine); it does not
# prove a clean system. --image defaults to the target's Ubuntu 24.04 R
# image (rstudio/r-base:<minor>-noble). Each sampled binary is installed
# from the repository the report names for it (the coverage report counts
# binaries of every active repository); --repo installs every one from that
# repository instead. The repository must be readable by the container
# without the admin token: a public repository, or a read token in the URL
# given as --registry (https://<user>:<read token>@registry.example).
#
# Writes a TSV (package, version, ok|needs_system_library|failed, Built
# line or reason) to --out and stdout, ending with a `# summary:` line of
# the three counts; a needs_system_library row is "installed, load
# unverified": not a failure and not a confirmation. Exits 1 when a
# package fails or none is sampled. The report's JSON is read with jq.
set -euo pipefail

registry="" repo="" target="ubuntu-24.04-x86_64" minor="" sample=50
engine="podman" image="" out="install-sample.tsv"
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
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$registry" ] || [ -z "$minor" ] || [ -z "${OSR_TOKEN:-}" ]; then
  echo "need --registry, --minor and OSR_TOKEN (an admin token)" >&2
  exit 2
fi
case "$engine" in podman|docker|host) ;; *) echo "--engine: podman, docker or host" >&2; exit 2 ;; esac
command -v jq >/dev/null || { echo "jq is needed to read the report" >&2; exit 2; }
[ -n "$image" ] || image="docker.io/rstudio/r-base:${minor}-noble"

report="$(mktemp)"
trap 'rm -f "$report"' EXIT
curl -fsS -H "Authorization: Bearer $OSR_TOKEN" "$registry/api/v1/builds/coverage" -o "$report"
scale="$(jq -r '.ranking.scale // "fixture"' "$report")"
date="$(jq -r '.ranking.date' "$report")"
source="$(jq -r '.ranking.source' "$report")"
mapfile -t picks < <(jq -r --arg t "$target" --arg m "$minor" \
  '.targets[] | select(.target == $t) | .r_minors[] | select(.r_minor == $m)
   | .install_sample[] | "\(.package) \(.version) \(.repository)"' "$report" | head -n "$sample")
repos_of() { echo "$registry/${repo:-$1}/bin/linux/$target/$minor"; }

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
  echo "# coverage ranking: $source, $date ($scale scale); sampled: ${#picks[@]}; at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$out"
failed=0 needs=0
for p in "${picks[@]}"; do
  read -r pkg ver from <<<"$p"
  repos="$(repos_of "$from")"
  if [ "$engine" = host ]; then
    line="$(Rscript -e "$check" "$repos" "$pkg" "$ver" 2>/dev/null | tail -n 1 || true)"
  else
    line="$("$engine" run --rm --network=host "$image" Rscript -e "$check" "$repos" "$pkg" "$ver" 2>/dev/null | tail -n 1 || true)"
  fi
  case "$line" in
    ok*) ;;
    # Installed as served; the clean system lacks a library it links.
    failed*"cannot open shared object file"*)
      needs=$((needs + 1)); line="needs_system_library	${line#failed	}" ;;
    *) failed=$((failed + 1)); [ -n "$line" ] || line="failed	no answer" ;;
  esac
  printf '%s\t%s\t%s\n' "$pkg" "$ver" "$line" >> "$out"
done
# Story 6.3 review F429: three counts; a needs_system_library row is
# installed but its load is unverified: neither a failure nor confirmed.
ok=$(( ${#picks[@]} - needs - failed ))
echo "# summary: $ok ok, $needs needs_system_library (installed, load unverified), $failed failed of ${#picks[@]} sampled" >> "$out"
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
