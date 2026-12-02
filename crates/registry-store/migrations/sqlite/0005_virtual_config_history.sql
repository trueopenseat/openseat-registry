-- min_compatible: 1
-- 0005_virtual_config_history (story 1.3 review F4): the configuration of
-- each virtual repository (its own config, and its members in order with
-- each member's config) by event `seq`, so a dated virtual view resolves
-- through the configuration in force at its day's `last_seq` (AD-17 "the
-- index is history"). A row holds from its `seq` until the next row's.
-- Also an index for the scheduler's eviction of unused live view docs
-- (review F5).
-- Virtuals saved before this migration have no row until their next save;
-- their dated views read the current configuration until then. Additive:
-- a binary of schema 1 to 4 still runs on it. Forward-only: never edit
-- after a release contains it. The other backend's file of the same number
-- holds the same logical schema (AD-27).
CREATE TABLE virtual_config (
    id TEXT PRIMARY KEY NOT NULL,
    virtual_id TEXT NOT NULL REFERENCES repositories (id),
    seq INTEGER NOT NULL,
    config TEXT NOT NULL,
    UNIQUE (virtual_id, seq)
) STRICT;

CREATE INDEX view_cache_last_used ON view_cache (last_used_at);
