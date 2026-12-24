-- min_compatible: 1
-- 0026_binary_imports (E06 story 6.4, R9; OQ-6): binary import from
-- upstream sources. `import_sources` holds each source an installation
-- admin saved (another OpenSeat registry, r-universe or Posit Public
-- Package Manager: `kind`), whether it is enabled, and its terms check as
-- last recorded (outcome `passed` or `failed`, the reference, who and
-- when, and the `kind` and `url` it was made for; every check is also an
-- audit event). A source is enabled only with a passed check made for
-- its kind and URL as they are. `binary_imports` records each binary file a
-- `build.import` job asked a source for, per repository and stored file
-- name (`<target>/<r_minor>/imported/<package>_<version>.tar.gz`) and
-- source: `imported` (staged through the full gate, `digest` its bytes) or
-- `refused` (its bytes did not match the source's MD5sum, or the type
-- refused them; `asked_md5` the MD5sum the source's index gave: not asked
-- of that source again while its index gives the same, and an admin can
-- clear a refusal). An `imported` record is never replaced by a refusal.
-- `source_filename` names the source file of its package and version in
-- the repository (`<package>_<version>.tar.gz`): an import is listed and
-- served only while that file's current decision is published or yanked
-- (ruling F452); a file stored under an import's name with no `imported`
-- record is neither listed nor served.
-- `membership.key_seq`: the place of the row in the order that picks the
-- one binary of a key (ruling F451: a built and an imported binary). NULL:
-- `added_seq`. A yank or an unyank closes the row and opens another, which
-- carries the place; a file that left membership and returns gets a new one.
-- Additive: new tables and a nullable column a binary of an older schema
-- ignores. Forward-only:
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
    terms_kind TEXT,
    terms_url TEXT,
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
    source_filename TEXT NOT NULL,
    url TEXT NOT NULL,
    digest TEXT,
    outcome TEXT NOT NULL,
    error TEXT,
    asked_md5 TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (repo_id, filename, source)
) STRICT;
CREATE INDEX binary_imports_by_package ON binary_imports (repo_id, package);
ALTER TABLE membership ADD COLUMN key_seq INTEGER;
