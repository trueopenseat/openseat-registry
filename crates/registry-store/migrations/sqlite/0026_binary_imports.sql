-- min_compatible: 1
-- 0026_binary_imports (E06 story 6.4, R9; OQ-6): binary import from
-- upstream sources. `import_sources` holds each source an installation
-- admin saved (another OpenSeat registry, r-universe or Posit Public
-- Package Manager: `kind`), whether it is enabled, and its terms check as
-- last recorded (outcome `passed` or `failed`, the reference, who and
-- when; every check is also an audit event). A source is enabled only
-- with a passed check. `binary_imports` records each binary file a
-- `build.import` job asked a source for, per repository and stored file
-- name (`<target>/<r_minor>/imported/<package>_<version>.tar.gz`) and
-- source: `imported` (staged through the full gate, `digest` its bytes) or
-- `refused` (its bytes did not match the source's MD5sum, or the source
-- gave none; never asked of that source again).
-- Additive: new tables a binary of an older schema ignores. Forward-only:
-- never edit after a release contains it. The other backend's file of the
-- same number holds the same logical schema (AD-27).
CREATE TABLE import_sources (
    name TEXT PRIMARY KEY NOT NULL,
    kind TEXT NOT NULL,
    url TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    priority INTEGER NOT NULL,
    terms_outcome TEXT,
    terms_reference TEXT,
    terms_by_kind TEXT,
    terms_by_id TEXT,
    terms_at INTEGER,
    revision INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) STRICT;
CREATE TABLE binary_imports (
    repo_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    source TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    target TEXT NOT NULL,
    r_minor TEXT NOT NULL,
    url TEXT NOT NULL,
    digest TEXT,
    outcome TEXT NOT NULL,
    error TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (repo_id, filename, source)
) STRICT;
CREATE INDEX binary_imports_by_target ON binary_imports (target, r_minor, outcome);
