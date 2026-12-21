-- min_compatible: 1
-- 0017_ppm_demand_and_imports (E05 story 5.3): binary demand and
-- historical snapshot imports. `binary_demands` holds one row per
-- repository, package, version, wanted target (the canonical JSON of what a
-- client asked for that the repository had no file of) and UTC day, so a
-- fallback is recorded once a day (`binary.requested`, read by E06).
-- `snapshot_imports` is an admin's historical package set for a proxy
-- (OQ-5): a seed run `as_of` a date before the proxy first observed
-- anything, the versions it picked, and the view key (and the event seq it
-- was rendered at) its pre-rendered documents were last stored under.
-- Demand rows of earlier days are pruned as new ones arrive (by `day`).
-- Additive: new tables a binary of an
-- older schema ignores. Forward-only: never edit after a release contains
-- it. The other backend's file of the same number holds the same logical
-- schema (AD-27). 0016 is story 7.2's (attestations), independent of these tables.
CREATE TABLE binary_demands (
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    wanted TEXT NOT NULL,
    day TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (repo_id, package, version, wanted, day)
) STRICT;
CREATE INDEX binary_demands_by_day ON binary_demands (day, repo_id);
CREATE TABLE snapshot_imports (
    id TEXT PRIMARY KEY NOT NULL,
    repo_id TEXT NOT NULL REFERENCES repositories (id),
    date TEXT NOT NULL,
    seed_id TEXT NOT NULL REFERENCES seeds (id),
    view_key TEXT,
    view_seq INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;
CREATE INDEX snapshot_imports_by_repo ON snapshot_imports (repo_id, date);
CREATE UNIQUE INDEX snapshot_imports_by_seed ON snapshot_imports (seed_id);
CREATE TABLE snapshot_import_versions (
    import_id TEXT NOT NULL REFERENCES snapshot_imports (id),
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    PRIMARY KEY (import_id, package, version)
) STRICT;
CREATE INDEX snapshot_import_versions_by_package ON snapshot_import_versions (package, import_id);
