#!/usr/bin/env bash
# Rolling-upgrade check (story 1.4; spine AD-20, arch-epic AD-27): a
# replica of the previous build keeps working while a replica of this build
# migrates the shared Postgres schema, and can still restart on it.
#
#   1. the previous build starts on a fresh schema (migrating it to its
#      newest migration) and creates an organisation and a repository;
#   2. this build starts beside it on the same schema and blob directory,
#      applying its newer migrations;
#   3. the previous build still answers /readyz, reads what this build
#      wrote and writes what this build reads;
#   4. the previous build restarts on the migrated schema (no
#      store.schema_too_new) and answers again.
#   5. (story 6.7, F539) while the previous build runs, the fleet floor does
#      not rise past it; once it has stopped, `fleet finalize` raises it, and
#      the previous build is refused with store.schema_too_new. Skipped when
#      both builds are of one level.
#
# Usage: scripts/rolling-upgrade-check.sh [--base <git-ref>] [--head-bin <path>]
#
#   --base <ref>      The previous build (default: the merge base with
#                     origin/main, else main).
#   --head-bin <path> This build's binary (default: built here with
#                     --features test-fixtures).
#
# Needs REGISTRY_TEST_POSTGRES_URL (a database the script may create a
# schema in), cargo, git, curl and psql.
set -euo pipefail

die() {
    echo "rolling-upgrade-check: $*" >&2
    exit 1
}

base=""
head_bin=""
while [ $# -gt 0 ]; do
    case "$1" in
    --base)
        [ $# -ge 2 ] || die "--base needs a ref"
        base="$2"
        shift
        ;;
    --head-bin)
        [ $# -ge 2 ] || die "--head-bin needs a path"
        head_bin="$2"
        shift
        ;;
    -h | --help)
        sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *) die "unknown argument '$1'; see --help" ;;
    esac
    shift
done

url="${REGISTRY_TEST_POSTGRES_URL:-}"
[ -n "$url" ] || die "REGISTRY_TEST_POSTGRES_URL is not set"
for tool in cargo git curl psql; do
    command -v "$tool" >/dev/null || die "'$tool' is needed and was not found"
done

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
if [ -z "$base" ]; then
    base="$(git merge-base HEAD origin/main 2>/dev/null || git merge-base HEAD main)"
fi
base_sha="$(git rev-parse --verify "$base^{commit}")" || die "no commit '$base'"

work="$root/target/rolling-upgrade"
mkdir -p "$work"
tree="$work/base-$base_sha"

# --- the two binaries --------------------------------------------------------
if [ ! -x "$tree/target/debug/openseat-registry" ]; then
    rm -rf "$tree"
    git worktree prune
    git worktree add --detach "$tree" "$base_sha" >/dev/null
    (cd "$tree" && cargo build --locked --features test-fixtures -p registry-server --bin openseat-registry)
fi
old_bin="$tree/target/debug/openseat-registry"
if [ -z "$head_bin" ]; then
    cargo build --locked --features test-fixtures -p registry-server --bin openseat-registry
    head_bin="$root/target/debug/openseat-registry"
fi
[ -x "$head_bin" ] || die "$head_bin is not an executable"

# --- a fresh schema and the shared files -------------------------------------
run="$(mktemp -d "$work/run.XXXXXX")"
schema="ru$(date +%s)$$"
psql "$url" -q -c "CREATE SCHEMA $schema" >/dev/null
sep='?'
case "$url" in *\?*) sep='&' ;; esac
echo "${url}${sep}options=-c%20search_path%3D${schema}" >"$run/db-url"
token="osr_rollingrollingrollingrollingrollingroll"
echo "$token" >"$run/admin.token"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$run/k1.key"
pids=()
cleanup() {
    for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
    wait 2>/dev/null || true
    psql "$url" -q -c "DROP SCHEMA $schema CASCADE" >/dev/null 2>&1 || true
}
trap cleanup EXIT

config() { # config <name>
    cat <<CFG
[server]
listen = "127.0.0.1:0"
instance_name = "$1"
[data]
dir = "$run/$1"
[blobs]
path = "$run/blobs"
[store]
backend = "postgres"
url_file = "$run/db-url"
[bootstrap]
admin_token_file = "$run/admin.token"
[[blob_urls.keys]]
kid = "k1"
file = "$run/k1.key"
[telemetry]
log_format = "text"
[scanners.stub]
required = true
media_types = ["application/vnd.openseat.stub.archive"]
embedded = true
egress = "none"
CFG
}

start() { # start <name> <binary>; sets $addr
    config "$1" >"$run/$1.toml"
    "$2" serve --config "$run/$1.toml" >"$run/$1.out" 2>"$run/$1.err" &
    pids+=("$!")
    for _ in $(seq 1 100); do
        if line="$(head -n 1 "$run/$1.out" 2>/dev/null)" && [ -n "$line" ]; then
            addr="${line#openseat-registry listening on }"
            return 0
        fi
        if ! kill -0 "${pids[-1]}" 2>/dev/null; then
            cat "$run/$1.err" >&2
            die "$1 ($2) did not start"
        fi
        sleep 0.1
    done
    die "$1 did not report its address"
}

api() { # api <method> <base> <path> [json]
    curl -fsS -X "$1" -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
        ${4:+--data "$4"} "$2$3"
}

expect_ready() { # expect_ready <base> <who>
    code="$(curl -s -o /dev/null -w '%{http_code}' "$1/readyz")"
    [ "$code" = 200 ] || die "$2: /readyz answered $code"
}

# 1. The previous build on a fresh schema.
start old "$old_bin"
old="$addr"
expect_ready "$old" "previous build"
api POST "$old" /api/v1/orgs '{"name":"default"}' >/dev/null
api POST "$old" /api/v1/orgs/default/repos '{"name":"old-made","kind":"hosted","repo_type":"stub"}' >/dev/null

# 2. This build beside it, migrating the schema.
start new "$head_bin"
new="$addr"
expect_ready "$new" "this build"
api GET "$new" /api/v1/orgs/default/repos/old-made >/dev/null ||
    die "this build cannot read what the previous build wrote"
api POST "$new" /api/v1/orgs/default/repos '{"name":"new-made","kind":"hosted","repo_type":"stub"}' >/dev/null

# 3. The previous build keeps working on the migrated schema.
expect_ready "$old" "previous build after the migration"
api GET "$old" /api/v1/orgs/default/repos/new-made >/dev/null ||
    die "the previous build cannot read what this build wrote"
api POST "$old" /api/v1/orgs/default/repos '{"name":"old-again","kind":"hosted","repo_type":"stub"}' >/dev/null ||
    die "the previous build cannot write after the migration"
api GET "$new" /api/v1/orgs/default/repos/old-again >/dev/null

# 4. The previous build restarts on the migrated schema.
kill "${pids[0]}"
wait "${pids[0]}" 2>/dev/null || true
start old2 "$old_bin"
expect_ready "$addr" "previous build restarted"

# 5. The fleet floor.
level_of() { # level_of <base>
    curl -fsS "$1/api/v1/meta" | sed -n 's/.*"schema":\([0-9]*\).*/\1/p'
}
finalize() { # finalize <all_nodes_upgraded>; the status, with $run/finalize.json
    curl -s -o "$run/finalize.json" -w '%{http_code}' -X POST \
        -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
        --data "{\"all_nodes_upgraded\":$1}" "$new/api/v1/fleet/finalize"
}
old_level="$(level_of "$addr")"
new_level="$(level_of "$new")"
if [ "$old_level" = "$new_level" ]; then
    floor_note="both builds are at level $new_level"
else
    # Without the operator's word an unrecorded node counts as running; a
    # recorded one is seen to run whatever the operator says.
    code="$(finalize false)"
    [ "$code" = 409 ] || die "finalize beside the previous build answered $code: $(cat "$run/finalize.json")"
    grep -q '"fleet.not_finalized"' "$run/finalize.json" || die "$(cat "$run/finalize.json")"
    expect_ready "$addr" "previous build after a refused finalize"
    kill "${pids[-1]}"
    wait "${pids[-1]}" 2>/dev/null || true
    # This build raises the floor once it has recorded itself for 90 seconds.
    for _ in $(seq 1 60); do
        code="$(finalize true)"
        [ "$code" = 409 ] && grep -q '"settling"' "$run/finalize.json" || break
        sleep 2
    done
    [ "$code" = 200 ] || die "finalize after the previous build stopped answered $code: $(cat "$run/finalize.json")"
    config old3 >"$run/old3.toml"
    if timeout 60 "$old_bin" serve --config "$run/old3.toml" >"$run/old3.out" 2>"$run/old3.err"; then
        die "the previous build ran on a store finalized for level $new_level"
    fi
    grep -q 'store.schema_too_new' "$run/old3.err" ||
        die "the previous build was not refused for its level: $(cat "$run/old3.err")"
    expect_ready "$new" "this build after the finalize"
    floor_note="finalized to level $new_level, the previous build ($old_level) is refused"
fi

applied="$(psql "$(cat "$run/db-url")" -At -c 'SELECT max(number) FROM schema_migrations')"
echo "rolling-upgrade-check: previous build $base_sha kept working on schema $applied migrated by $head_bin; $floor_note"
