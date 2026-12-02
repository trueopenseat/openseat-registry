-- min_compatible: 1
-- 0003_upstream_checks_and_seeds (story 1.2 review): when each proxied
-- package was last read upstream, found or not (the refresh gap and the
-- metadata TTL apply to it), and background seeds with one row per listed
-- package (api-v1 `getSeed`). Additive: a binary of schema 1 or 2 still
-- runs on it. Forward-only: never edit after a release contains it. The
-- other backend's file of the same number holds the same logical schema
-- (AD-27).
CREATE TABLE upstream_checks (
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    package TEXT NOT NULL,
    checked_at INTEGER NOT NULL,
    found INTEGER NOT NULL,
    PRIMARY KEY (repo_id, package)
) STRICT;
CREATE TABLE seeds (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    request TEXT NOT NULL,
    planned INTEGER NOT NULL,
    total INTEGER NOT NULL
) STRICT;
CREATE TABLE seed_items (
    seed_id TEXT NOT NULL REFERENCES seeds (id),
    idx INTEGER NOT NULL,
    label TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT,
    job_key TEXT NOT NULL,
    done INTEGER NOT NULL,
    enqueued INTEGER NOT NULL,
    already_known INTEGER NOT NULL,
    unknown INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (seed_id, idx)
) STRICT;
