-- min_compatible: 1
-- 0015_upstream_file_metadata (E07 story 7.1 code review F4, F20, F28):
-- what an upstream announces about each file besides its digest, so a
-- proxy lists a file it has not fetched as the upstream does: its size,
-- whether it is yanked (PEP 592) and why, its upload time (PEP 700),
-- whether its version is a pre-release (pre-scan skips those), and facts
-- the type reads before the file is fetched, as a JSON object of text
-- (pypi: requires_python). Additive: nullable columns a binary of schema 1
-- to 12 ignores. Forward-only: never edit after a release contains it. The
-- other backend's file of the same number holds the same logical schema
-- (AD-27). 0013 and 0014 are left to stories in flight.
ALTER TABLE upstream_files ADD COLUMN size INTEGER;
ALTER TABLE upstream_files ADD COLUMN yanked INTEGER;
ALTER TABLE upstream_files ADD COLUMN yank_reason TEXT;
ALTER TABLE upstream_files ADD COLUMN upload_time INTEGER;
ALTER TABLE upstream_files ADD COLUMN prerelease INTEGER;
ALTER TABLE upstream_files ADD COLUMN facts_extra TEXT;
