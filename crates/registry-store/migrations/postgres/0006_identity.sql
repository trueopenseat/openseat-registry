-- min_compatible: 1
-- 0006_identity (E02 story 2.1; arch-epic-e02 Data schema, story 2.1 rows,
-- AD-47, AD-48, AD-50, AD-52, AD-56): local users, their role bindings,
-- every kind of `osr_` token (only the SHA-256 of a token is stored), the
-- token used on each event, and the pool of each external job.
-- Additive: a binary of schema 1 to 5 still runs on it (it ignores the new
-- nullable columns; external jobs it enqueues get pool NULL, which only
-- admin principals lease). Forward-only: never edit after a release
-- contains it. The other backend's file of the same number holds the same
-- logical schema (AD-27).
-- Upgrade lock (Postgres): the five events_* indexes below are built with
-- plain CREATE INDEX inside the migration transaction, so writes to
-- `events` (and with them every lifecycle write, which appends an event)
-- wait until the builds finish; reads continue. The wait grows with the
-- size of `events`. Kept as is by code review 2026-12-02 (F7): the
-- migration runner has no CONCURRENTLY (non-transactional) path yet.
CREATE TABLE users (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    login TEXT NOT NULL UNIQUE,
    display_name TEXT,
    email TEXT,
    state TEXT NOT NULL,
    idp_issuer TEXT,
    idp_subject TEXT,
    last_login_at BIGINT,
    UNIQUE (idp_issuer, idp_subject)
);

CREATE TABLE role_bindings (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users (id),
    role TEXT NOT NULL,
    resource TEXT NOT NULL,
    source TEXT NOT NULL,
    granted_by_kind TEXT NOT NULL,
    granted_by_id TEXT,
    UNIQUE (user_id, role, resource, source)
);
CREATE INDEX role_bindings_user ON role_bindings (user_id);

CREATE TABLE tokens (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    hash TEXT NOT NULL UNIQUE,
    hint TEXT NOT NULL,
    grants TEXT NOT NULL,
    owner_kind TEXT NOT NULL,
    owner_id TEXT,
    expires_at BIGINT,
    revoked_at BIGINT,
    revoked_by_kind TEXT,
    revoked_by_id TEXT,
    created_by_kind TEXT NOT NULL,
    created_by_id TEXT,
    fed_issuer TEXT,
    fed_subject TEXT,
    fed_jti TEXT,
    fed_claims TEXT,
    act TEXT
);
CREATE INDEX tokens_owner ON tokens (owner_kind, owner_id);

ALTER TABLE events ADD COLUMN principal_token_id TEXT;
CREATE INDEX events_principal ON events (principal_kind, principal_id, seq);
CREATE INDEX events_token ON events (principal_token_id, seq);
CREATE INDEX events_subject ON events (subject_kind, subject_id, seq);
CREATE INDEX events_type ON events (type, seq);
CREATE INDEX events_digest ON events (digest, seq);

ALTER TABLE jobs ADD COLUMN pool TEXT;
UPDATE jobs SET pool = 'scanners' WHERE kind = 'scan';
CREATE INDEX jobs_claim_pool ON jobs (pool, kind, priority, not_before) WHERE state IN ('queued', 'failed');
