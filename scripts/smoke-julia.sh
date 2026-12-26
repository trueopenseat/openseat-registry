#!/usr/bin/env bash
# smoke-julia.sh <base url> <admin token>: publishes one Julia package to a
# registry that has none and waits until the registry that Pkg would read
# lists it. For an installation that may lack what the server needs to make
# one, as the OCI image, which has no /tmp.
set -euo pipefail
base="$1" token="$2"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
api() { # api <path> <json>
  curl -fsS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    -d "$2" "$base/api/v1/$1" >/dev/null
}
api orgs '{"name":"smoke"}'
api orgs/smoke/repos '{"name":"jl","kind":"hosted","repo_type":"julia","visibility":"public","config":{"allow_unscanned":true}}'
mkdir -p "$dir/pkg/src"
printf 'name = "Smoke"\nuuid = "0d3c1e4b-5a6f-4c7d-8e9f-a0b1c2d3e4f5"\nversion = "0.1.0"\n' >"$dir/pkg/Project.toml"
printf 'module Smoke\nend\n' >"$dir/pkg/src/Smoke.jl"
tar -czf "$dir/pkg.tar.gz" --owner=0 --group=0 --mode=u=rwX,go=rX -C "$dir/pkg" Project.toml src
curl -fsS -H "Authorization: Bearer $token" -T "$dir/pkg.tar.gz" \
  "$base/smoke/jl/upload/Smoke/0.1.0" >/dev/null
for _ in $(seq 1 60); do
  registry="$(curl -fsS "$base/smoke/jl/registries")"
  if [ -n "$registry" ] && curl -fsS "$base/smoke/jl$registry" | tar -xzO Registry.toml | grep -q '"Smoke"'; then
    echo "$registry lists Smoke"
    exit 0
  fi
  sleep 0.5
done
echo "no registry lists Smoke: ${registry:-no registry}" >&2
curl -fsS -H "Authorization: Bearer $token" "$base/api/v1/jobs?kind=index.render" >&2 || true
exit 1
