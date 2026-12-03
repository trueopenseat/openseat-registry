-- min_compatible: 1
-- 0010_policies (E03 story 3.2; arch-epic-e03 Data schema, story 3.2 rows,
-- AD-63..AD-66, AD-68): declarative policy sets per organisation and
-- repository (TOML source and normalised form), the immutable effective
-- sets by revision hash, review approvals, the findings behind the
-- `flagged` annotation, and the min_age release time of a decision.
-- The effective revision of a repository is computed from its two sets on
-- read (no repo_policy table). Additive: a binary of schema 1 to 8 still
-- runs on it. Forward-only: never edit after a release contains it. The
-- other backend's file of the same number holds the same logical schema
-- (AD-27). Numbered 0010: story 2.3 takes 0009.
CREATE TABLE policy_sets (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    org_id TEXT NOT NULL REFERENCES organisations (id),
    repo_id TEXT REFERENCES repositories (id),
    source TEXT NOT NULL,
    normalised TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX policy_sets_scope ON policy_sets (org_id, coalesce(repo_id, ''));

CREATE TABLE policy_revisions (
    hash TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    normalised TEXT NOT NULL
) STRICT;

CREATE TABLE approvals (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    artifact_id TEXT NOT NULL REFERENCES artifacts (id),
    decision_id TEXT NOT NULL REFERENCES decisions (id),
    action TEXT NOT NULL,
    principal_kind TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    person_key TEXT NOT NULL,
    note TEXT,
    UNIQUE (decision_id, person_key, action)
) STRICT;

CREATE TABLE decision_flags (
    repo_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    adapter TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (repo_id, artifact_id, adapter, finding_id)
) STRICT;

ALTER TABLE decisions ADD COLUMN not_before INTEGER;
