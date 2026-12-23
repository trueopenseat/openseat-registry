-- min_compatible: 1
-- 0025_build_triage (E06 story 6.3, R7, R8): the coverage report and the
-- triage of failed builds. `build_subjects` names what each build key
-- builds (package, version, target, R minor): written with every planned
-- build job (the scheduler's wait write), filled here from the build jobs
-- and keys written before it. `build_triage` holds one row per triaged
-- failure: the build job's id and when that failure happened (the key's
-- `updated_at`, or the dead job's `finished_at`), so a build that fails
-- again after a retry is untriaged again. `build_retries` counts the
-- scheduled retries of a build that went dead for infrastructure (the
-- backoff doubles per round). `build_attempts.outcome` records how each
-- attempt ended (`built`, `failed`, `infrastructure`, `lease_lost`,
-- `cancelled`; NULL while it runs) and `error` the runner's message.
-- Additive: new tables and nullable columns a binary of an older schema
-- ignores. Forward-only: never edit after a release contains it. The other
-- backend's file of the same number holds the same logical schema
-- (AD-27). 0018, 0022, 0023 and 0024 are unused (0023 and 0024 were
-- reserved and never used); 0020 is E09 story 9.1's.
CREATE TABLE build_subjects (
    cache_key TEXT PRIMARY KEY NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    target TEXT NOT NULL,
    r_minor TEXT NOT NULL,
    created_at BIGINT NOT NULL
);
CREATE INDEX build_subjects_by_target ON build_subjects (target, r_minor, package);
CREATE TABLE build_triage (
    job_id TEXT NOT NULL,
    failed_at BIGINT NOT NULL,
    note TEXT NOT NULL,
    principal_kind TEXT NOT NULL,
    principal_id TEXT,
    triaged_at BIGINT NOT NULL,
    PRIMARY KEY (job_id, failed_at)
);
CREATE TABLE build_retries (
    cache_key TEXT PRIMARY KEY NOT NULL,
    rounds BIGINT NOT NULL,
    last_at BIGINT NOT NULL
);
ALTER TABLE build_attempts ADD COLUMN outcome TEXT;
ALTER TABLE build_attempts ADD COLUMN error TEXT;
INSERT INTO build_subjects (cache_key, package, version, target, r_minor, created_at)
    SELECT cache_key, package, version, target, r_minor, created_at FROM build_keys
    ON CONFLICT DO NOTHING;
-- Only build jobs' payloads are read as JSON: the kind is filtered in a
-- materialized CTE first (no other kind's payload is ever cast), and a
-- `\u0000` escape (serde_json's NUL, which Postgres' JSON refuses) is read
-- as U+FFFD (SQLite's file guards with `json_valid`).
WITH b AS MATERIALIZED (
    SELECT idempotency_key,
        replace(payload, chr(92) || 'u0000', chr(92) || 'ufffd')::json AS p, created_at
    FROM jobs WHERE kind = 'build'
)
INSERT INTO build_subjects (cache_key, package, version, target, r_minor, created_at)
    SELECT idempotency_key, p->'source'->>'package', p->'source'->>'version',
        p->>'target', p->>'r_minor', created_at
    FROM b
    WHERE p->'source'->>'package' IS NOT NULL
        AND p->'source'->>'version' IS NOT NULL
        AND p->>'target' IS NOT NULL
        AND p->>'r_minor' IS NOT NULL
    ON CONFLICT DO NOTHING;
