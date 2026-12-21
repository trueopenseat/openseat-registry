-- min_compatible: 1
-- 0019_builds (E06 story 6.1, AD-18): R binary builds. `build_keys` holds
-- one row per cache key (source sha256, R minor, distro, arch, image
-- digest, LinkingTo versions), written once by the first result for it:
-- `built` with the binary's digest and its provenance record, or
-- `failed` (the negative cache) with the failure; a key is never built
-- again. `job_outputs` records the blobs a runner uploaded for a build
-- job (`PUT /api/v1/jobs/{id}/outputs`), so a result names only its own.
-- Additive: new tables a binary of an older schema ignores. Forward-only:
-- never edit after a release contains it. The other backend's file of the
-- same number holds the same logical schema (AD-27). 0018 is reserved for
-- E08 story 8.1.
CREATE TABLE build_keys (
    cache_key TEXT PRIMARY KEY NOT NULL,
    source_digest TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    target TEXT NOT NULL,
    r_minor TEXT NOT NULL,
    image_digest TEXT NOT NULL,
    state TEXT NOT NULL,
    binary_digest TEXT,
    binary_size INTEGER,
    provenance TEXT,
    failure TEXT,
    job_id TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;
CREATE INDEX build_keys_by_source ON build_keys (source_digest);
CREATE INDEX build_keys_by_binary ON build_keys (binary_digest);
CREATE TABLE job_outputs (
    job_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (job_id, digest)
) STRICT;
