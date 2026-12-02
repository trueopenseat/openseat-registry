-- min_compatible: 1
-- 0007_sessions_and_logs (E02 story 2.2; arch-epic-e02 Data schema, story
-- 2.2 rows, AD-51, AD-53): console sessions (only the SHA-256 of a
-- session value is stored), pending OIDC sign-ins (state and nonce as
-- SHA-256; the PKCE verifier stays server-side so any replica can finish
-- the flow), the download log and the anonymous download aggregates.
-- Additive: new tables only; a binary of schema 1 to 6 ignores them.
-- download_log and download_agg rows are never deleted (INV-9).
-- Forward-only: never edit after a release contains it. The other
-- backend's file of the same number holds the same logical schema (AD-27).
CREATE TABLE sessions (
    id TEXT PRIMARY KEY NOT NULL,
    hash TEXT NOT NULL UNIQUE,
    user_id TEXT NOT NULL REFERENCES users (id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ended_at INTEGER,
    idp_issuer TEXT NOT NULL
) STRICT;
CREATE INDEX sessions_user ON sessions (user_id);

CREATE TABLE oidc_logins (
    state_hash TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    nonce_hash TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    return_to TEXT
) STRICT;

CREATE TABLE download_log (
    id TEXT PRIMARY KEY NOT NULL,
    at INTEGER NOT NULL,
    principal_kind TEXT NOT NULL,
    principal_id TEXT,
    token_id TEXT,
    org_id TEXT NOT NULL,
    repo_id TEXT NOT NULL,
    served_repo_id TEXT NOT NULL,
    view TEXT,
    digest TEXT,
    path TEXT NOT NULL,
    decision_id TEXT,
    client TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    ranged INTEGER NOT NULL
) STRICT;
CREATE INDEX download_log_digest ON download_log (digest, at);
CREATE INDEX download_log_principal ON download_log (principal_id, at);
CREATE INDEX download_log_repo_at ON download_log (repo_id, at);
CREATE INDEX download_log_at ON download_log (at, id);
CREATE INDEX download_log_token ON download_log (token_id, at);
CREATE INDEX download_log_org ON download_log (org_id, at);

-- decision_id is '' when the bytes had no decision (serve_then_scan).
CREATE TABLE download_agg (
    day TEXT NOT NULL,
    repo_id TEXT NOT NULL,
    digest TEXT NOT NULL,
    decision_id TEXT NOT NULL,
    count INTEGER NOT NULL,
    PRIMARY KEY (day, repo_id, digest, decision_id)
) STRICT;
CREATE INDEX download_agg_digest ON download_agg (digest);
