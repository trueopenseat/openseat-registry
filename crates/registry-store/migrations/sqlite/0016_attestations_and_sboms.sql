-- min_compatible: 1
-- 0016_attestations_and_sboms (E07 story 7.2; spine AD-22): verified
-- attestations and attached SBOMs, keyed by the digest of the file they
-- are about, so every ecosystem (PEP 740 here, npm provenance in E08)
-- shares them. An attestation is stored once per (subject digest,
-- predicate type): the first verified one stands. `bundle_digest` is the
-- content-addressed blob of the attestation object as uploaded;
-- `publisher` is the signer identity bound to the trusted publisher
-- (JSON). Additive: new tables a binary of schema 1 to 15 ignores.
-- Forward-only: never edit after a release contains it. The other
-- backend's file of the same number holds the same logical schema
-- (AD-27). 0017 is story 5.2's.
CREATE TABLE attestations (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    subject_digest TEXT NOT NULL,
    predicate_type TEXT NOT NULL,
    bundle_digest TEXT NOT NULL,
    publisher TEXT NOT NULL,
    verified_at INTEGER NOT NULL,
    integrated_time INTEGER NOT NULL,
    log_index INTEGER NOT NULL,
    created_by_kind TEXT NOT NULL,
    created_by_id TEXT,
    UNIQUE (subject_digest, predicate_type)
) STRICT;

CREATE TABLE sboms (
    id TEXT PRIMARY KEY NOT NULL,
    created_at INTEGER NOT NULL,
    subject_digest TEXT NOT NULL,
    digest TEXT NOT NULL,
    format TEXT NOT NULL,
    spec_version TEXT NOT NULL,
    media_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_by_kind TEXT NOT NULL,
    created_by_id TEXT,
    UNIQUE (subject_digest, digest)
) STRICT;
