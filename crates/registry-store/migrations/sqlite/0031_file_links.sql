-- min_compatible: 1
-- 0031_file_links (E09 story 4): what a stored file names. Both tables
-- belong to the file (`artifacts`: its bytes under its names), not to a
-- repository: which repositories hold it, and in what state, is in
-- `decisions`.
-- `file_link_scans`: one row per file read for its links, written with the
-- file's staging. No row: not read yet (taken in by a build from before
-- this migration), never "names nothing". `reader`: the version of the
-- type's reader; one that has got better since reads the file again.
-- `gap` is null when `file_links` has all it names; else why it may name
-- others, `unreadable` (a part of it was not read) or `dynamic` (it chooses
-- them when it runs), with `reason` in words. `links` is the number of rows
-- it has in `file_links`.
-- `file_links`: one row per target the file names. `kind` says what the
-- target is (`julia_artifact`: an artifact's tree hash); `meta` is JSON of
-- the type's own (Julia: each entry's name, platform and `lazy`).
-- Additive: new tables and an index a binary of an older schema ignores. Forward-only:
-- never edit after a release contains it. The other backend's file of the
-- same number holds the same logical schema (AD-27).
CREATE TABLE file_link_scans (
    artifact_id TEXT PRIMARY KEY NOT NULL REFERENCES artifacts (id),
    scanned_at INTEGER NOT NULL,
    reader INTEGER NOT NULL,
    links INTEGER NOT NULL,
    gap TEXT,
    reason TEXT
) STRICT;
CREATE TABLE file_links (
    artifact_id TEXT NOT NULL REFERENCES artifacts (id),
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    meta TEXT NOT NULL,
    PRIMARY KEY (artifact_id, kind, target)
) STRICT;
CREATE INDEX file_links_target ON file_links (kind, target);
-- From a file to the repositories that hold it: until now only found by
-- repository.
CREATE INDEX decisions_artifact ON decisions (artifact_id) WHERE current IN (1, 2);
