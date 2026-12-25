-- min_compatible: 1
-- 0027_build_reopens (E06 story 6.1 follow-up, rulings F511 to F520): a
-- failed build key whose system requirement list is new is built again.
-- One row per list a key failed with before it was reopened: `fingerprint`
-- is the sha256 hex of that attempt's distribution package names, sorted
-- and joined by newlines; `failure` is the failed key's failure as it was
-- and `failed_at` its `updated_at`. A list on record is never tried again
-- for its key, which bounds the attempts. The failed key's own row is
-- deleted when it is reopened, so a binary of an older schema records the
-- new result as it records any other.
-- Additive: a new table a binary of an older schema ignores. Forward-only:
-- never edit after a release contains it. The other backend's file of the
-- same number holds the same logical schema (AD-27).
CREATE TABLE build_reopens (
    cache_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    failure TEXT NOT NULL,
    failed_at INTEGER NOT NULL,
    reopened_at INTEGER NOT NULL,
    PRIMARY KEY (cache_key, fingerprint)
) STRICT;
