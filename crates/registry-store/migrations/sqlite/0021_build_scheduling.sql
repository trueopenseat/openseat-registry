-- min_compatible: 1
-- 0021_build_scheduling (E06 story 6.2, AD-18): the build scheduler.
-- `build_waits` holds one edge per unbuilt dependency key a parked build
-- job waits on (its own key, the dependency's key); a key recorded built
-- removes its edges and releases a job left with none, a key recorded
-- failed blocks its waiters (`blocked_by`). `build_watches` names the
-- decisions to plan again when a source of a package is published in a
-- repository (a missing, blocking or LinkingTo dependency). `build_requests`
-- are the on-demand and ranked wants of a repository (`version` `*`: the
-- newest), planned when their source is published. `build_attempts` are the
-- leases of build jobs, for the daily CPU-hour budget (`[build]
-- daily_cpu_hours`). `build_deps` are the dependency digests each built key
-- was built with (its provenance `deps`), read by the gate: a derived binary
-- is held while one of them is quarantined in its repository (owner
-- decision F92), filled here from every key with a provenance (built, or
-- turned failed after its binary was published: story 6.2 review F200).
-- Additive: new tables a binary of an older schema ignores. Forward-only:
-- never edit after a release contains it. The other backend's file of the
-- same number holds the same logical schema (AD-27). 0018 is reserved;
-- 0020 is E09 story 9.1's.
CREATE TABLE build_waits (
    cache_key TEXT NOT NULL,
    dep_key TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (cache_key, dep_key)
) STRICT;
CREATE INDEX build_waits_by_dep ON build_waits (dep_key);
CREATE TABLE build_watches (
    repo_id TEXT NOT NULL,
    package TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (repo_id, package, decision_id)
) STRICT;
CREATE TABLE build_requests (
    repo_id TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    target TEXT NOT NULL,
    r_minor TEXT NOT NULL,
    tier TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (repo_id, package, version, target, r_minor)
) STRICT;
CREATE TABLE build_attempts (
    job_id TEXT NOT NULL,
    fencing INTEGER NOT NULL,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    cpus INTEGER NOT NULL,
    timeout_ms INTEGER NOT NULL,
    PRIMARY KEY (job_id, fencing)
) STRICT;
CREATE INDEX build_attempts_by_start ON build_attempts (started_at);
CREATE TABLE build_deps (
    cache_key TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY (cache_key, digest)
) STRICT;
CREATE INDEX build_deps_by_digest ON build_deps (digest);
INSERT OR IGNORE INTO build_deps (cache_key, digest)
    SELECT k.cache_key, json_extract(d.value, '$.digest')
    FROM build_keys k, json_each(k.provenance, '$.deps') d
    WHERE k.provenance IS NOT NULL
        AND json_extract(d.value, '$.digest') IS NOT NULL;
