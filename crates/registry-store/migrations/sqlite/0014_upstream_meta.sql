-- min_compatible: 1
-- 0014_upstream_meta (E05 story 5.1): what an upstream index says about an
-- observed file beyond its location (a CRAN `PACKAGES` stanza's fields,
-- as JSON), so a proxy in `upstream` index mode lists a file it has not
-- fetched yet with its dependencies. The index on `index_docs` finds one
-- package's parts of the aggregate root docs (variant `part:<package>`)
-- without reading the repository's other docs. NULL for types that keep nothing,
-- and for rows observed before this migration. Additive: a binary of
-- schema 1 to 12 ignores the column. 0012 is story 3.3's, 0013 was left
-- to story 4.3 and 0015 is story 7.1's. Forward-only: never edit after a
-- release contains it. The other backend's file of the same number holds
-- the same logical schema (AD-27).
ALTER TABLE upstream_files ADD COLUMN meta TEXT;
CREATE INDEX index_docs_variant ON index_docs (repo_id, variant);
