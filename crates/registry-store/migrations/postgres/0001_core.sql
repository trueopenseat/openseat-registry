-- min_compatible: 1
-- 0001_core (story 1.1): arch-epic E01 § Data schema and migrations.
-- Forward-only: never edit after a release contains it. The SQLite file
-- of the same number holds the same logical schema (AD-27).
CREATE TABLE leases (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    name TEXT NOT NULL UNIQUE,
    holder TEXT NOT NULL,
    fencing BIGINT NOT NULL,
    expires_at BIGINT NOT NULL
);

CREATE TABLE event_seq (
    id BIGINT PRIMARY KEY NOT NULL CHECK (id = 1),
    value BIGINT NOT NULL,
    last_at BIGINT NOT NULL
);
INSERT INTO event_seq (id, value, last_at) VALUES (1, 0, 0);

CREATE TABLE events (
    seq BIGINT PRIMARY KEY NOT NULL,
    id TEXT NOT NULL UNIQUE,
    type TEXT NOT NULL,
    at BIGINT NOT NULL,
    principal_kind TEXT NOT NULL,
    principal_id TEXT,
    org_id TEXT,
    repo_id TEXT,
    subject_kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    digest TEXT,
    package TEXT,
    reason TEXT,
    payload TEXT NOT NULL
);
CREATE INDEX events_repo_seq ON events (repo_id, seq);
CREATE INDEX events_at ON events (at);

CREATE TABLE organisations (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    name TEXT NOT NULL UNIQUE,
    display_name TEXT,
    state TEXT NOT NULL
);

CREATE TABLE repositories (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    org_id TEXT NOT NULL REFERENCES organisations (id),
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    repo_type TEXT NOT NULL,
    visibility TEXT NOT NULL,
    state TEXT NOT NULL,
    config TEXT NOT NULL,
    head_seq BIGINT NOT NULL,
    observed_from TEXT,
    UNIQUE (org_id, name)
);

CREATE TABLE blobs (
    digest TEXT PRIMARY KEY NOT NULL,
    size BIGINT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE TABLE artifacts (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    digest TEXT NOT NULL REFERENCES blobs (digest),
    repo_type TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    media_type TEXT NOT NULL,
    size BIGINT NOT NULL,
    purl TEXT NOT NULL,
    facts TEXT NOT NULL,
    script_digest TEXT,
    UNIQUE (repo_type, package, version, filename, digest)
);
CREATE INDEX artifacts_digest ON artifacts (digest);

CREATE TABLE decisions (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    artifact_id TEXT NOT NULL REFERENCES artifacts (id),
    policy_revision TEXT NOT NULL,
    current BIGINT NOT NULL,
    state TEXT NOT NULL,
    reason TEXT,
    flagged BIGINT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    UNIQUE (repo_id, artifact_id, policy_revision)
);
CREATE UNIQUE INDEX decisions_current ON decisions (repo_id, artifact_id) WHERE current = 1;
CREATE UNIQUE INDEX decisions_file_claim ON decisions (repo_id, package, version, filename)
    WHERE current = 1 AND state <> 'rejected';
CREATE INDEX decisions_repo_state ON decisions (repo_id, state) WHERE current = 1;

CREATE TABLE verdicts (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    digest TEXT NOT NULL,
    adapter TEXT NOT NULL,
    adapter_version TEXT NOT NULL,
    db_epoch TEXT NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    job_id TEXT,
    envelope TEXT NOT NULL,
    UNIQUE (digest, adapter, adapter_version, db_epoch)
);

CREATE TABLE membership (
    id TEXT PRIMARY KEY NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    artifact_id TEXT NOT NULL REFERENCES artifacts (id),
    decision_id TEXT NOT NULL REFERENCES decisions (id),
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    yanked BIGINT NOT NULL,
    added_seq BIGINT NOT NULL,
    removed_seq BIGINT
);
CREATE UNIQUE INDEX membership_open_file ON membership (repo_id, package, version, filename)
    WHERE removed_seq IS NULL;
CREATE INDEX membership_repo_pkg_seq ON membership (repo_id, package, added_seq);
CREATE INDEX membership_artifact ON membership (artifact_id);

CREATE TABLE index_docs (
    id TEXT PRIMARY KEY NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    doc_key TEXT NOT NULL,
    variant TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES blobs (digest),
    media_type TEXT NOT NULL,
    rendered_seq BIGINT NOT NULL,
    script_digest TEXT,
    updated_at BIGINT NOT NULL,
    UNIQUE (repo_id, doc_key, variant)
);

CREATE TABLE jobs (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    revision BIGINT NOT NULL,
    kind TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    priority BIGINT NOT NULL,
    state TEXT NOT NULL,
    attempts BIGINT NOT NULL,
    max_attempts BIGINT NOT NULL,
    not_before BIGINT NOT NULL,
    capabilities_required TEXT NOT NULL,
    payload TEXT NOT NULL,
    repo_id TEXT,
    subject_digest TEXT,
    fencing BIGINT NOT NULL,
    lease_holder TEXT,
    lease_expires_at BIGINT,
    timeout_ms BIGINT NOT NULL,
    rearm BIGINT NOT NULL,
    result TEXT,
    last_error TEXT,
    finished_at BIGINT,
    UNIQUE (kind, idempotency_key)
);
CREATE INDEX jobs_claim ON jobs (kind, priority, not_before) WHERE state IN ('queued', 'failed');
CREATE INDEX jobs_reap ON jobs (lease_expires_at) WHERE state = 'leased';

CREATE TABLE bootstrap_admin (
    id TEXT PRIMARY KEY NOT NULL,
    created_at BIGINT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    hint TEXT NOT NULL
);
