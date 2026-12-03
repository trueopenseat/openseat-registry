-- min_compatible: 1
-- 0012_feed_quarantine (E03 story 3.3; arch-epic-e03 Data schema, story
-- 3.3 rows, AD-62, AD-67, AD-69): each adapter's announced version and
-- data epoch, the rescan runs an epoch change starts, repository-scoped
-- exemptions of one finding of one digest (never deleted: INV-9), and the
-- basis a decision entered `published` on (verdicts, exemption,
-- unscanned, derived) and the required adapters then, for the gate audit. Additive: a binary of schema 1
-- to 11 still runs on it. Forward-only: never edit after a release
-- contains it. The other backend's file of the same number holds the same
-- logical schema (AD-27). Story 4.3 takes 0013 if it needs one.
CREATE TABLE scanner_state (
    name TEXT PRIMARY KEY NOT NULL,
    version TEXT NOT NULL,
    db_epoch TEXT NOT NULL,
    announced_at INTEGER NOT NULL,
    announced_by_kind TEXT NOT NULL,
    announced_by_id TEXT
) STRICT;

CREATE TABLE rescan_runs (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    adapter TEXT NOT NULL,
    adapter_version TEXT NOT NULL,
    db_epoch TEXT NOT NULL,
    cursor TEXT,
    enqueued INTEGER NOT NULL,
    state TEXT NOT NULL,
    finished_at INTEGER
) STRICT;
-- One row per run: an epoch announced again starts a new run, and the
-- earlier run keeps its history (story 3.3 review F12).
CREATE INDEX rescan_runs_adapter ON rescan_runs (adapter, state);

CREATE TABLE exemptions (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    digest TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    -- The adapter whose finding it names: the one the grant names, else
    -- the adapter whose verdict held the finding (story 3.3 review F7).
    adapter TEXT,
    -- `malware` when the grant named a malware finding; only such an
    -- exemption covers one (OQ-31; story 3.3 review F7).
    finding_kind TEXT,
    reason TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    approver_kind TEXT NOT NULL,
    approver_id TEXT,
    state TEXT NOT NULL,
    ended_at INTEGER,
    ended_by_kind TEXT,
    ended_by_id TEXT
) STRICT;
CREATE INDEX exemptions_active ON exemptions (repo_id, digest) WHERE state = 'active';
CREATE INDEX exemptions_expiry ON exemptions (expires_at) WHERE state = 'active';
CREATE INDEX exemptions_digest ON exemptions (digest);

ALTER TABLE decisions ADD COLUMN publish_basis TEXT;
-- The required adapters (JSON list of names) in force when the decision
-- last entered `published`, for the gate audit (story 3.3 review F9).
ALTER TABLE decisions ADD COLUMN published_required TEXT;
