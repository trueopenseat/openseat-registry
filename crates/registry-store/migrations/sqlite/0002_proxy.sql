-- min_compatible: 1
-- 0002_proxy (story 1.2): upstream observations of proxy repositories
-- (arch-epic E01 § Data schema and migrations, AD-38). Additive: a binary
-- of schema 1 still runs on it. Forward-only: never edit after a release
-- contains it. The other backend's file of the same number holds the same
-- logical schema (AD-27).
CREATE TABLE upstream_files (
    id TEXT PRIMARY KEY NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    url TEXT NOT NULL,
    upstream_sha256 TEXT,
    observed_at INTEGER NOT NULL,
    refreshed_at INTEGER NOT NULL,
    UNIQUE (repo_id, package, version, filename)
) STRICT;
