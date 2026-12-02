-- min_compatible: 1
-- 0007_trust (E03 story 3.1; arch-epic-e03 Data schema, story 3.1 rows,
-- AD-59): the scanner registrations last seen at start, so a changed
-- [scanners.<name>] table is recorded once as scanner.registered,
-- scanner.updated or scanner.removed (story 3.1 crit 1). Report blobs of
-- verdicts are ordinary blobs rows (no membership), so nothing else is
-- needed here. Additive: a binary of schema 1 to 6 still runs on it.
-- Forward-only: never edit after a release contains it. The other
-- backend's file of the same number holds the same logical schema (AD-27).
CREATE TABLE scanner_registrations (
    name TEXT PRIMARY KEY NOT NULL,
    registration TEXT NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;
