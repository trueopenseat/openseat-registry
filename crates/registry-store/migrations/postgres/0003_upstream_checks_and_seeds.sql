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
    checked_at BIGINT NOT NULL,
    found BIGINT NOT NULL,
    PRIMARY KEY (repo_id, package)
);
CREATE TABLE seeds (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    request TEXT NOT NULL,
    planned BIGINT NOT NULL,
    total BIGINT NOT NULL
);
CREATE TABLE seed_items (
    seed_id TEXT NOT NULL REFERENCES seeds (id),
    idx BIGINT NOT NULL,
    label TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT,
    job_key TEXT NOT NULL,
    done BIGINT NOT NULL,
    enqueued BIGINT NOT NULL,
    already_known BIGINT NOT NULL,
    unknown BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (seed_id, idx)
);
