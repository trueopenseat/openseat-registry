-- min_compatible: 1
-- 0011_federation (E02 story 2.3; arch-epic-e02 Data schema, story 2.3
-- rows, AD-54, AD-55, AD-57): federation rules (trusted publishing `ci`,
-- and `hub`, which E11 profiles), the discovery documents and JWKS each
-- issuer last served, the `jti` of every exchanged subject token (the
-- primary key refuses a replay), and the publish holds of stage-only
-- uploads. Holds are keyed by decision (a decision is one artifact in one
-- repository). Additive: new tables only; a binary of schema 1 to 8
-- ignores them. Forward-only: never edit after a release contains it. The
-- other backend's file of the same number holds the same logical schema
-- (AD-27).
CREATE TABLE federation_rules (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    issuer TEXT NOT NULL,
    audience TEXT NOT NULL,
    matchers TEXT NOT NULL,
    grants TEXT NOT NULL,
    max_ttl_ms INTEGER NOT NULL,
    scope_org_id TEXT,
    priority INTEGER NOT NULL,
    enabled INTEGER NOT NULL,
    created_by_kind TEXT NOT NULL,
    created_by_id TEXT,
    jwks_checked_at INTEGER NOT NULL
) STRICT;
CREATE UNIQUE INDEX federation_rules_name ON federation_rules (coalesce(scope_org_id, ''), name);
CREATE INDEX federation_rules_issuer ON federation_rules (issuer) WHERE enabled = 1;

CREATE TABLE federation_jwks (
    issuer TEXT PRIMARY KEY NOT NULL,
    discovery TEXT NOT NULL,
    jwks TEXT NOT NULL,
    fetched_at INTEGER NOT NULL
) STRICT;

CREATE TABLE federation_jti (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (issuer, jti)
) STRICT;
CREATE INDEX federation_jti_expires ON federation_jti (expires_at);

CREATE TABLE publish_holds (
    decision_id TEXT PRIMARY KEY NOT NULL,
    repo_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    staged_by_kind TEXT NOT NULL,
    staged_by_id TEXT,
    released_at INTEGER,
    released_by_kind TEXT,
    released_by_id TEXT
) STRICT;
