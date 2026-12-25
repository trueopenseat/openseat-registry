-- min_compatible: 1
-- 0028_fleet_nodes (E06 story 6.7, rulings F535 to F539): the processes that
-- have this store open. One row per process start (`id`; `instance` is the
-- configured or generated name, which two processes may share), with its level
-- (the newest migration it knows), its roles and when it was last seen by the
-- database's clock. A process adds its row once the schema is migrated and
-- before it serves, keeps `seen_at` fresh (Postgres; a SQLite store has one
-- process, held off by its lock file), and removes the row when it stops.
-- `steady_since` is the start of its unbroken run of such records: only a
-- process that has recorded itself for long enough may raise the floor, so
-- that every other one had the time to record itself too.
--
-- A store created by a build that knows this migration also starts with this
-- row's `min_compatible` at this migration's own number: no process that is
-- not recorded here can ever have opened it, or can. On any other store the
-- value stays 1 until a feature that old processes would misread is used, or
-- an operator runs `fleet finalize` (registry_store::level).
-- Additive: a new table a binary of an older schema ignores. Forward-only:
-- never edit after a release contains it. The other backend's file of the
-- same number holds the same logical schema (AD-27).
CREATE TABLE nodes (
    id TEXT PRIMARY KEY NOT NULL,
    instance TEXT NOT NULL,
    roles TEXT NOT NULL,
    level INTEGER NOT NULL,
    started_at INTEGER NOT NULL,
    seen_at INTEGER NOT NULL,
    steady_since INTEGER NOT NULL
) STRICT;
