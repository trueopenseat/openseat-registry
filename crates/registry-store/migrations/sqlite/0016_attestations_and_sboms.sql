-- min_compatible: 1
-- 0016_attestations_and_sboms (E07 story 7.2; spine AD-22): verified
-- attestations and attached SBOMs. Each row is about one file of one
-- repository: (repo_id, package, version, filename) and the digest of its
-- bytes, so a record is served only for the file it was verified and
-- staged with, never for the same bytes in another repository or under
-- another name (code review 7.2 F1, F2). The tables are
-- ecosystem-neutral (PEP 740 here, npm provenance in E08). An attestation
-- is stored once per (file, predicate type), written in the transaction
-- that stages the file (review F3). `bundle_digest` is the
-- content-addressed blob of the attestation re-serialised from its
-- verified fields (review F7); `publisher` is the signer identity bound
-- to the trusted publisher (JSON). `tokens.fed_binding` is the snapshot
-- of the id-token claims an attestation's signer is bound to (story 7.2
-- review F5, F6; tokens-federation.yaml). Additive: new tables and a
-- nullable column a binary of schema 1 to 15 ignores. Forward-only: never
-- edit after a release contains it. The other backend's file of the same
-- number holds the same logical schema (AD-27). 0017 is story 5.2's.
CREATE TABLE attestations (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    repo_id TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    subject_digest TEXT NOT NULL,
    predicate_type TEXT NOT NULL,
    bundle_digest TEXT NOT NULL,
    publisher TEXT NOT NULL,
    verified_at INTEGER NOT NULL,
    integrated_time INTEGER NOT NULL,
    log_index INTEGER NOT NULL,
    created_by_kind TEXT NOT NULL,
    created_by_id TEXT,
    UNIQUE (repo_id, package, version, filename, subject_digest, predicate_type)
) STRICT;

CREATE INDEX attestations_by_subject ON attestations (subject_digest);

CREATE TABLE sboms (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    repo_id TEXT NOT NULL,
    package TEXT NOT NULL,
    version TEXT NOT NULL,
    filename TEXT NOT NULL,
    subject_digest TEXT NOT NULL,
    digest TEXT NOT NULL,
    format TEXT NOT NULL,
    spec_version TEXT NOT NULL,
    media_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_by_kind TEXT NOT NULL,
    created_by_id TEXT,
    UNIQUE (repo_id, package, version, filename, subject_digest, digest)
) STRICT;

CREATE INDEX sboms_by_subject ON sboms (subject_digest);

ALTER TABLE tokens ADD COLUMN fed_binding TEXT;
