-- min_compatible: 1
-- 0004_virtual_snapshots (story 1.3): the ordered members of virtual
-- repositories (AD-45), on-demand virtual and dated index documents
-- (AD-37), and closed UTC days (AD-17, AD-39). Additive: a binary of
-- schema 1 to 3 still runs on it. Forward-only: never edit after a release
-- contains it. The other backend's file of the same number holds the same
-- logical schema (AD-27).
CREATE TABLE virtual_members (
    id TEXT PRIMARY KEY NOT NULL,
    virtual_id TEXT NOT NULL REFERENCES repositories (id),
    position INTEGER NOT NULL,
    member_id TEXT NOT NULL REFERENCES repositories (id),
    UNIQUE (virtual_id, position),
    UNIQUE (virtual_id, member_id)
) STRICT;
CREATE INDEX virtual_members_member ON virtual_members (member_id);

CREATE TABLE view_cache (
    id TEXT PRIMARY KEY NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    view_key TEXT NOT NULL,
    doc_key TEXT NOT NULL,
    variant TEXT NOT NULL,
    digest TEXT NOT NULL REFERENCES blobs (digest),
    media_type TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER NOT NULL,
    UNIQUE (repo_id, view_key, doc_key, variant)
) STRICT;

CREATE TABLE snapshot_day (
    date TEXT PRIMARY KEY NOT NULL,
    last_seq INTEGER NOT NULL,
    closed_at INTEGER NOT NULL,
    fencing INTEGER NOT NULL
) STRICT;
