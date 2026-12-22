//! Offline verification of Sigstore-signed in-toto attestations in the
//! PEP 740 attestation form (E07 story 7.2; spine AD-22: verify and serve,
//! never issue). Nothing here contacts Sigstore: a pinned trust root
//! ([`TrustRoot`]) says which Fulcio authorities, Rekor logs and CT logs
//! are trusted, and when.
//!
//! [`verify`] follows sigstore-python's DSSE verification, for Rekor v1
//! `dsse` 0.0.1 entries (what PyPI's trusted publishers produce):
//!
//! 0. the object is exactly a PEP 740 version 1 attestation: no field
//!    this release does not know, at any level (review F10);
//! 1. the Rekor v1 entry's SET verifies with a v1 log key trusted at its
//!    integration time, which it signs (so that time is authenticated
//!    before anything is dated by it; review F22); the entry agrees with
//!    the envelope and certificate; its inclusion proof reaches a
//!    checkpoint of that log (origin and signer named) for the same tree;
//! 2. the signing certificate chains to a Fulcio authority valid at that
//!    time, for code signing, with digital-signature key usage;
//! 3. it carries a valid SCT from a trusted CT log, of the log's own
//!    algorithm, dated between the certificate's start and the
//!    integration;
//! 4. the DSSE signature over the statement verifies with its key; the
//!    integration time is within the certificate's validity;
//! 5. the statement is in-toto v1 with exactly one subject, the expected
//!    file name and sha256, and an expected predicate type.
//!
//! [`Verified::attestation`] is the attestation re-serialised from the
//! fields verified, the only form a caller stores and serves.
//!
//! The caller then binds [`Identity`] to the publisher it trusts. The
//! spine's candidate crate (`sigstore` 0.15/0.16) is not used: it needs
//! OpenSSL or aws-lc-rs as its crypto backend (the workspace is on ring)
//! and does not check the inclusion proof or SET (story 7.2 plan).

pub mod bundle;
pub mod cert;
pub mod der;
pub mod root;
#[cfg(feature = "test-signer")]
pub mod testsigner;
pub mod tlog;

pub use root::TrustRoot;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cert::{Cert, SigAlg};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The DSSE payload type of an in-toto statement.
pub const INTOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const INTOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
/// PEP 740's predicate types PyPI accepts.
pub const PYPI_PUBLISH_V1: &str = "https://docs.pypi.org/attestations/publish/v1";
pub const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";

/// Proof hashes beyond this are refused (a 2^64 tree needs 64).
const MAX_PROOF_HASHES: usize = 64;

/// How far an SCT's time may lie outside the certificate's start and the
/// log's integration (the CT log, Fulcio and Rekor keep separate clocks).
const SCT_SKEW_SECS: u64 = 60;

/// Why an attestation did not verify. `reason` is a stable code a client
/// can branch on; `detail` says what, in words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub reason: &'static str,
    pub detail: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason, self.detail)
    }
}

pub mod reason {
    /// Not a PEP 740 attestation object (shape, encodings, sizes).
    pub const MALFORMED: &str = "malformed";
    /// The certificate does not chain to a trusted authority at the time
    /// of signing, or is not a code-signing certificate.
    pub const CERTIFICATE: &str = "certificate";
    /// No valid SCT from a trusted CT log.
    pub const SCT: &str = "sct";
    /// The DSSE signature does not verify.
    pub const SIGNATURE: &str = "signature";
    /// The log entry, its inclusion proof, checkpoint or SET.
    pub const TRANSPARENCY_LOG: &str = "transparency_log";
    /// A log entry kind this release does not verify (Rekor v2).
    pub const UNSUPPORTED: &str = "unsupported";
    /// The statement's shape or predicate type.
    pub const STATEMENT: &str = "statement";
    /// The subject's name or digest is not the file's.
    pub const SUBJECT: &str = "subject";
    /// The signer is not the publisher of the upload (set by callers).
    pub const PUBLISHER: &str = "publisher";
}

fn fail(reason: &'static str, detail: impl Into<String>) -> Failure {
    Failure {
        reason,
        detail: detail.into(),
    }
}

fn malformed(d: impl Into<String>) -> Failure {
    fail(reason::MALFORMED, d)
}

/// What the attestation must be about.
#[derive(Clone, Debug)]
pub struct Expect<'a> {
    /// The subject's name: the file name (PEP 740), or the package URL
    /// npm provenance names (`pkg:npm/%40acme/utils@1.0.0`; E08 story 8.2).
    pub filename: &'a str,
    pub digest: SubjectDigest,
    pub predicate_types: &'a [&'a str],
}

/// The digest the statement's one subject must carry: PEP 740 names a
/// file by `sha256`, npm provenance a tarball by `sha512` (E08 story 8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubjectDigest {
    Sha256([u8; 32]),
    Sha512([u8; 64]),
}

impl SubjectDigest {
    /// The in-toto `digest` key and the lowercase hex value.
    fn key_and_hex(&self) -> (&'static str, String) {
        match self {
            SubjectDigest::Sha256(d) => ("sha256", hex::encode(d)),
            SubjectDigest::Sha512(d) => ("sha512", hex::encode(d)),
        }
    }
}

/// Who signed, as Fulcio recorded it in the certificate.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Identity {
    pub issuer: String,
    /// URI or email subject alternative names.
    pub san: Vec<String>,
    pub source_repository_uri: Option<String>,
    pub build_signer_uri: Option<String>,
    pub build_config_uri: Option<String>,
    /// The git ref the workflow ran for (`refs/heads/main`).
    pub source_repository_ref: Option<String>,
    /// The forge's immutable id of the source repository (GitHub
    /// `repository_id`, GitLab `project_id`).
    pub source_repository_identifier: Option<String>,
    /// The forge's immutable id of its owner (GitHub
    /// `repository_owner_id`, GitLab `namespace_id`).
    pub source_repository_owner_identifier: Option<String>,
}

/// A verified attestation.
#[derive(Clone, Debug)]
pub struct Verified {
    pub predicate_type: String,
    pub statement: Value,
    pub identity: Identity,
    /// When Rekor integrated the entry (seconds since the epoch).
    pub integrated_time: i64,
    pub log_index: i64,
    /// The attestation object rebuilt from the verified fields only.
    pub attestation: Value,
}

/// The object `v` at `what`, holding only `keys` (review F10: a field
/// this release does not verify is refused, not stored).
fn object<'v>(
    v: &'v Value,
    what: &str,
    keys: &[&str],
) -> Result<&'v serde_json::Map<String, Value>, Failure> {
    let o = v
        .as_object()
        .ok_or_else(|| malformed(format!("{what} is not an object")))?;
    if let Some(k) = o.keys().find(|k| !keys.contains(&k.as_str())) {
        return Err(malformed(format!("{what} has an unknown field `{k}`")));
    }
    Ok(o)
}

fn b64(v: &Value, what: &str) -> Result<Vec<u8>, Failure> {
    v.as_str()
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(|| malformed(format!("{what} is not base64")))
}

/// Protobuf JSON writes int64 as a string of decimal digits; a JSON
/// number is taken too. One encoding per value (review F35).
fn int(v: &Value, what: &str) -> Result<u64, Failure> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => der::decimal(s),
        _ => None,
    }
    .ok_or_else(|| malformed(format!("{what} is not a count")))
}

/// DSSE's pre-authentication encoding.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

/// A certificate's PEM text.
pub fn pem(der: &[u8]) -> String {
    let b = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

fn pem_der(text: &str) -> Option<Vec<u8>> {
    let body: String = text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .concat();
    STANDARD.decode(body.trim()).ok()
}

/// `id-kp-codeSigning`.
static CODE_SIGNING: [u8; 8] = [0x2b, 6, 1, 5, 5, 7, 3, 3];

/// Step 2: the authority whose chain verifies the leaf at `at`.
fn verify_chain<'r>(leaf: &[u8], root: &'r TrustRoot, at: u64) -> Result<&'r [Vec<u8>], Failure> {
    use rustls_pki_types::{CertificateDer, UnixTime};
    let ee_der = CertificateDer::from(leaf);
    let ee = webpki::EndEntityCert::try_from(&ee_der)
        .map_err(|e| fail(reason::CERTIFICATE, format!("not a certificate: {e}")))?;
    let time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(at));
    let algs = &[
        webpki::ring::ECDSA_P256_SHA256,
        webpki::ring::ECDSA_P256_SHA384,
        webpki::ring::ECDSA_P384_SHA256,
        webpki::ring::ECDSA_P384_SHA384,
        webpki::ring::ED25519,
        webpki::ring::RSA_PKCS1_2048_8192_SHA256,
        webpki::ring::RSA_PKCS1_2048_8192_SHA384,
        webpki::ring::RSA_PKCS1_2048_8192_SHA512,
    ];
    let at = i64::try_from(at).unwrap_or(i64::MAX);
    let mut last = String::from("no certificate authority is trusted at the time of signing");
    for ca in root.authorities.iter().filter(|a| a.valid.contains(at)) {
        let Some((root_cert, intermediates)) = ca.chain.split_last() else {
            continue;
        };
        let root_der = CertificateDer::from(root_cert.as_slice());
        let Ok(anchor) = webpki::anchor_from_trusted_cert(&root_der) else {
            continue;
        };
        let inter: Vec<CertificateDer<'_>> = intermediates
            .iter()
            .map(|c| CertificateDer::from(c.as_slice()))
            .collect();
        match ee.verify_for_usage(
            algs,
            &[anchor],
            &inter,
            time,
            webpki::KeyUsage::required(&CODE_SIGNING),
            None,
            None,
        ) {
            Ok(_) => return Ok(&ca.chain),
            Err(e) => {
                last = format!("the certificate does not chain to a trusted authority: {e:?}")
            }
        }
    }
    Err(fail(reason::CERTIFICATE, last))
}

/// A TLS big-endian u16 length and what follows it.
fn u16_at(b: &[u8]) -> Option<(usize, &[u8])> {
    let (h, t) = b.split_at_checked(2)?;
    Some((usize::from(u16::from_be_bytes([h[0], h[1]])), t))
}

/// One embedded SCT, checked against `root` (`Err` says why not).
fn check_sct(
    sct: &[u8],
    leaf: &Cert<'_>,
    issuer_key_hash: &[u8; 32],
    tbs: &[u8],
    root: &TrustRoot,
    integrated: u64,
) -> Result<(), String> {
    // version(1) log_id(32) timestamp(8) extensions(2+n) alg(2) sig(2+n)
    if sct.first() != Some(&0) {
        return Err("not a v1 SCT".into());
    }
    if sct.len() < 1 + 32 + 8 + 2 {
        return Err("a short SCT".into());
    }
    let log_id = &sct[1..33];
    let ts = &sct[33..41];
    let (ext_len, after) = u16_at(&sct[41..]).ok_or("a short SCT")?;
    let (ext, after) = after.split_at_checked(ext_len).ok_or("a short SCT")?;
    let (alg, after) = after.split_at_checked(2).ok_or("a short SCT")?;
    let (sig_len, sig) = u16_at(after).ok_or("a short SCT")?;
    if sig.len() != sig_len {
        return Err("an SCT signature of the wrong length".into());
    }
    let ms = u64::from_be_bytes(ts.try_into().map_err(|_| "a short SCT")?);
    let secs = ms / 1000;
    let at = i64::try_from(secs).unwrap_or(i64::MAX);
    let log = root
        .ctlogs
        .iter()
        .find(|l| l.is_v1() && l.key_id == log_id && l.valid.contains(at))
        .ok_or("from no CT log trusted at its time")?;
    // Review F23: the algorithm the SCT declares is its log's.
    if alg != log.alg.tls_code() {
        return Err(format!(
            "its algorithm {alg:?} is not its log's {:?}",
            log.alg.tls_code()
        ));
    }
    // Review F11: issued after the certificate started and before the
    // entry was integrated.
    let not_before = u64::try_from(leaf.not_before).unwrap_or_default();
    if secs + SCT_SKEW_SECS < not_before || secs > integrated.saturating_add(SCT_SKEW_SECS) {
        return Err("dated outside the certificate's issuance".into());
    }
    let key = cert::spki_key(&log.spki).ok_or("its log's key cannot be read")?;
    let mut signed = vec![0u8, 0u8];
    signed.extend_from_slice(ts);
    signed.extend_from_slice(&[0, 1]);
    signed.extend_from_slice(issuer_key_hash);
    let len = u32::try_from(tbs.len()).map_err(|_| "a TBS too large")?;
    signed.extend_from_slice(&len.to_be_bytes()[1..]);
    signed.extend_from_slice(tbs);
    signed.extend_from_slice(&u16::try_from(ext.len()).unwrap_or_default().to_be_bytes());
    signed.extend_from_slice(ext);
    if !cert::verify_with(log.alg, &key, &signed, sig) {
        return Err("its signature does not verify".into());
    }
    Ok(())
}

/// Step 3: an embedded SCT from a trusted CT log over the precertificate.
fn verify_sct(
    leaf: &Cert<'_>,
    chain: &[Vec<u8>],
    root: &TrustRoot,
    integrated: u64,
) -> Result<(), Failure> {
    let e = leaf
        .extension(cert::OID_SCT_LIST)
        .ok_or_else(|| fail(reason::SCT, "the certificate carries no SCT"))?;
    let (list, _) = der::expect(e.value, der::OCTET_STRING)
        .ok_or_else(|| fail(reason::SCT, "the SCT list is not an OCTET STRING"))?;
    let issuer = chain
        .iter()
        .filter_map(|c| Cert::parse(c))
        .find(|c| c.subject == leaf.issuer)
        .ok_or_else(|| fail(reason::SCT, "the certificate's issuer is not in the chain"))?;
    let issuer_key_hash: [u8; 32] = Sha256::digest(issuer.spki).into();
    let tbs = leaf
        .tbs_without_sct()
        .ok_or_else(|| fail(reason::SCT, "the certificate cannot be read"))?;
    let (total, mut r) = u16_at(list.value).ok_or_else(|| fail(reason::SCT, "a short SCT list"))?;
    if r.len() != total {
        return Err(fail(reason::SCT, "a short SCT list"));
    }
    // Review F36: say why each SCT was not taken.
    let mut why = Vec::new();
    while !r.is_empty() {
        let (n, rest) = u16_at(r).ok_or_else(|| fail(reason::SCT, "a short SCT"))?;
        let (sct, rest) = rest
            .split_at_checked(n)
            .ok_or_else(|| fail(reason::SCT, "a short SCT"))?;
        r = rest;
        match check_sct(sct, leaf, &issuer_key_hash, &tbs, root, integrated) {
            Ok(()) => return Ok(()),
            Err(w) => why.push(format!("SCT {}: {w}", why.len() + 1)),
        }
    }
    Err(fail(
        reason::SCT,
        format!(
            "no SCT from a trusted CT log verifies ({})",
            if why.is_empty() {
                "the list is empty".to_owned()
            } else {
                why.join("; ")
            }
        ),
    ))
}

/// A transparency entry as read (shape checked, nothing verified yet).
struct Entry<'v> {
    log_index: u64,
    key_id: Vec<u8>,
    integrated: u64,
    set: Vec<u8>,
    body_b64: &'v str,
    body: Vec<u8>,
    proof_index: u64,
    tree_size: u64,
    root_hash: Vec<u8>,
    hashes: Vec<[u8; 32]>,
    checkpoint: &'v str,
}

fn read_entry(v: &Value) -> Result<Entry<'_>, Failure> {
    object(
        v,
        "the transparency entry",
        &[
            "logIndex",
            "logId",
            "kindVersion",
            "integratedTime",
            "inclusionPromise",
            "inclusionProof",
            "canonicalizedBody",
        ],
    )?;
    let kind = &v["kindVersion"];
    object(kind, "kindVersion", &["kind", "version"])?;
    if kind["kind"] != "dsse" || kind["version"] != "0.0.1" {
        return Err(fail(
            reason::UNSUPPORTED,
            format!(
                "transparency log entries of kind {}/{} are not verified by this release (Rekor v1 dsse 0.0.1 only)",
                kind["kind"], kind["version"]
            ),
        ));
    }
    object(&v["logId"], "logId", &["keyId"])?;
    let promise = &v["inclusionPromise"];
    if promise.is_null() {
        return Err(fail(
            reason::TRANSPARENCY_LOG,
            "the entry has no signed entry timestamp: its integration time is unverified",
        ));
    }
    object(promise, "inclusionPromise", &["signedEntryTimestamp"])?;
    let p = &v["inclusionProof"];
    if p.is_null() {
        return Err(fail(
            reason::TRANSPARENCY_LOG,
            "the entry has no inclusion proof",
        ));
    }
    object(
        p,
        "inclusionProof",
        &["logIndex", "rootHash", "treeSize", "hashes", "checkpoint"],
    )?;
    object(&p["checkpoint"], "inclusionProof.checkpoint", &["envelope"])?;
    let hashes = p["hashes"]
        .as_array()
        .ok_or_else(|| malformed("inclusionProof.hashes is not a list"))?;
    if hashes.len() > MAX_PROOF_HASHES {
        return Err(fail(
            reason::TRANSPARENCY_LOG,
            "the inclusion proof is too long",
        ));
    }
    let mut proof = Vec::with_capacity(hashes.len());
    for h in hashes {
        proof.push(
            b64(h, "inclusionProof.hashes")?
                .try_into()
                .map_err(|_| malformed("an inclusion proof hash is not 32 bytes"))?,
        );
    }
    let body_b64 = v["canonicalizedBody"]
        .as_str()
        .ok_or_else(|| malformed("canonicalizedBody is missing"))?;
    Ok(Entry {
        log_index: int(&v["logIndex"], "logIndex")?,
        key_id: b64(&v["logId"]["keyId"], "logId.keyId")?,
        integrated: int(&v["integratedTime"], "integratedTime")?,
        set: b64(&promise["signedEntryTimestamp"], "signedEntryTimestamp")?,
        body_b64,
        body: b64(&v["canonicalizedBody"], "canonicalizedBody")?,
        proof_index: int(&p["logIndex"], "inclusionProof.logIndex")?,
        tree_size: int(&p["treeSize"], "inclusionProof.treeSize")?,
        root_hash: b64(&p["rootHash"], "inclusionProof.rootHash")?,
        hashes: proof,
        checkpoint: p["checkpoint"]["envelope"]
            .as_str()
            .ok_or_else(|| malformed("inclusionProof.checkpoint.envelope is not text"))?,
    })
}

/// The entry re-serialised from its read fields (protobuf JSON form).
fn entry_json(e: &Entry<'_>) -> Value {
    serde_json::json!({
        "logIndex": e.log_index.to_string(),
        "logId": { "keyId": STANDARD.encode(&e.key_id) },
        "kindVersion": { "kind": "dsse", "version": "0.0.1" },
        "integratedTime": e.integrated.to_string(),
        "inclusionPromise": { "signedEntryTimestamp": STANDARD.encode(&e.set) },
        "inclusionProof": {
            "logIndex": e.proof_index.to_string(),
            "rootHash": STANDARD.encode(&e.root_hash),
            "treeSize": e.tree_size.to_string(),
            "hashes": e.hashes.iter().map(|h| STANDARD.encode(h)).collect::<Vec<_>>(),
            "checkpoint": { "envelope": e.checkpoint },
        },
        "canonicalizedBody": e.body_b64,
    })
}

/// Step 1: the Rekor v1 entry. Returns the authenticated integration time.
fn verify_tlog(
    e: &Entry<'_>,
    leaf_der: &[u8],
    payload: &[u8],
    sig: &[u8],
    root: &TrustRoot,
) -> Result<u64, Failure> {
    let tl = |d: &str| fail(reason::TRANSPARENCY_LOG, d);
    let at = i64::try_from(e.integrated).map_err(|_| malformed("integratedTime is too large"))?;
    // A v1 log (review F26), trusted when the entry was integrated.
    let log = root
        .tlogs
        .iter()
        .find(|l| l.is_v1() && l.key_id == e.key_id && l.valid.contains(at))
        .ok_or_else(|| tl("the entry is not from a log trusted at its integration time"))?;
    let key = cert::spki_key(&log.spki).ok_or_else(|| tl("the log's key cannot be read"))?;
    // The SET first: the log's signature over the body, the integration
    // time and the index, the only time source of a Rekor v1 entry
    // (sigstore-python counts the time only with a verified promise).
    // Nothing is dated by the time before it verifies (review F22).
    let set_payload = tlog::set_payload(
        e.body_b64,
        e.integrated,
        &hex::encode(&e.key_id),
        e.log_index,
    );
    if !cert::verify_with(log.alg, &key, &set_payload, &e.set) {
        return Err(tl("the signed entry timestamp does not verify"));
    }
    let b: Value = serde_json::from_slice(&e.body).map_err(|_| tl("the entry body is not JSON"))?;
    if b["kind"] != "dsse" || b["apiVersion"] != "0.0.1" {
        return Err(tl("the entry body is not a dsse 0.0.1 entry"));
    }
    let ph = &b["spec"]["payloadHash"];
    if ph["algorithm"] != "sha256"
        || ph["value"].as_str() != Some(hex::encode(Sha256::digest(payload)).as_str())
    {
        return Err(tl("the entry's payload hash is not the statement's"));
    }
    let sigs = b["spec"]["signatures"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let [s] = sigs else {
        return Err(tl("the entry does not hold exactly one signature"));
    };
    let entry_sig = s["signature"]
        .as_str()
        .and_then(|x| STANDARD.decode(x).ok());
    let verifier = s["verifier"]
        .as_str()
        .and_then(|x| STANDARD.decode(x).ok())
        .and_then(|p| String::from_utf8(p).ok())
        .and_then(|p| pem_der(&p));
    if entry_sig.as_deref() != Some(sig) || verifier.as_deref() != Some(leaf_der) {
        return Err(tl(
            "the entry's signature or certificate is not the attestation's",
        ));
    }
    // Inclusion proof and its checkpoint. A shard's index is never past
    // the log-wide index the SET signs (review F25).
    if e.proof_index > e.log_index {
        return Err(tl(
            "the inclusion proof's index is past the entry's log index",
        ));
    }
    let leaf = tlog::leaf_hash(&e.body);
    if !tlog::verify_inclusion(e.proof_index, e.tree_size, &leaf, &e.hashes, &e.root_hash) {
        return Err(tl("the inclusion proof does not reach the root hash"));
    }
    let cp = tlog::verify_checkpoint(e.checkpoint, log.host(), &e.key_id, &key, log.alg)
        .ok_or_else(|| tl("the checkpoint is not signed by the log for its origin"))?;
    if cp.size != e.tree_size || cp.root != e.root_hash {
        return Err(tl("the checkpoint is not the inclusion proof's tree"));
    }
    Ok(e.integrated)
}

/// Verifies one PEP 740 attestation object against `root` and `expect`.
pub fn verify(att: &Value, root: &TrustRoot, expect: &Expect<'_>) -> Result<Verified, Failure> {
    // Step 0: exactly a version 1 object (review F10).
    object(
        att,
        "the attestation",
        &["version", "verification_material", "envelope"],
    )?;
    if att["version"].as_u64() != Some(1) {
        return Err(malformed("not a version 1 attestation"));
    }
    let vm = &att["verification_material"];
    object(
        vm,
        "verification_material",
        &["certificate", "transparency_entries"],
    )?;
    object(&att["envelope"], "envelope", &["statement", "signature"])?;
    let leaf_der = b64(&vm["certificate"], "verification_material.certificate")?;
    let entries = vm["transparency_entries"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let [entry] = entries else {
        return Err(malformed(
            "an attestation holds exactly one transparency entry",
        ));
    };
    let entry = read_entry(entry)?;
    let payload = b64(&att["envelope"]["statement"], "envelope.statement")?;
    let sig = b64(&att["envelope"]["signature"], "envelope.signature")?;
    let leaf = Cert::parse(&leaf_der)
        .ok_or_else(|| fail(reason::CERTIFICATE, "the certificate cannot be read"))?;

    // Step 1: the log entry, which authenticates the time of signing.
    let integrated = verify_tlog(&entry, &leaf_der, &payload, &sig, root)?;
    // Step 2, at that time.
    let chain = verify_chain(&leaf_der, root, integrated)?;
    // Key usage: digital signature (EKU code signing is checked above).
    let ku = leaf
        .extension("2.5.29.15")
        .and_then(|e| der::expect(e.value, der::BIT_STRING))
        .and_then(|(b, _)| b.value.get(1).copied());
    if ku.is_none_or(|bits| bits & 0x80 == 0) {
        return Err(fail(
            reason::CERTIFICATE,
            "the key usage is not digital signature",
        ));
    }
    // Step 3.
    verify_sct(&leaf, chain, root, integrated)?;

    // Step 4.
    let key = leaf.public_key().ok_or_else(|| {
        fail(
            reason::CERTIFICATE,
            "the certificate's key type is not supported",
        )
    })?;
    if !cert::verify_with(
        SigAlg::for_key(key.kind),
        &key,
        &pae(INTOTO_PAYLOAD_TYPE, &payload),
        &sig,
    ) {
        return Err(fail(
            reason::SIGNATURE,
            "the signature does not verify with the certificate",
        ));
    }
    let at = i64::try_from(integrated).unwrap_or(i64::MAX);
    if at < leaf.not_before || at > leaf.not_after {
        return Err(fail(
            reason::CERTIFICATE,
            "the entry was logged outside the certificate's validity",
        ));
    }

    // Step 5.
    let st: Value = serde_json::from_slice(&payload)
        .map_err(|_| fail(reason::STATEMENT, "the statement is not JSON"))?;
    if st["_type"] != INTOTO_STATEMENT_V1 {
        return Err(fail(reason::STATEMENT, "the statement is not in-toto v1"));
    }
    let predicate_type = st["predicateType"].as_str().unwrap_or_default().to_owned();
    if !expect.predicate_types.contains(&predicate_type.as_str()) {
        return Err(fail(
            reason::STATEMENT,
            format!("the predicate type `{predicate_type}` is not accepted"),
        ));
    }
    let subjects = st["subject"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let [subject] = subjects else {
        return Err(fail(
            reason::STATEMENT,
            "the statement must have exactly one subject",
        ));
    };
    if subject["name"].as_str() != Some(expect.filename) {
        return Err(fail(
            reason::SUBJECT,
            format!(
                "the subject `{}` is not `{}`",
                subject["name"].as_str().unwrap_or_default(),
                expect.filename
            ),
        ));
    }
    let (alg, want) = expect.digest.key_and_hex();
    if subject["digest"][alg].as_str() != Some(want.as_str()) {
        return Err(fail(
            reason::SUBJECT,
            format!("the subject's {alg} is not that of the uploaded bytes"),
        ));
    }

    let identity = Identity {
        issuer: leaf
            .oidc_issuer()
            .ok_or_else(|| fail(reason::CERTIFICATE, "the certificate names no OIDC issuer"))?,
        san: leaf.san(),
        source_repository_uri: leaf.claim(cert::OID_SOURCE_REPOSITORY_URI),
        build_signer_uri: leaf.claim(cert::OID_BUILD_SIGNER_URI),
        build_config_uri: leaf.claim(cert::OID_BUILD_CONFIG_URI),
        source_repository_ref: leaf.claim(cert::OID_SOURCE_REPOSITORY_REF),
        source_repository_identifier: leaf.claim(cert::OID_SOURCE_REPOSITORY_IDENTIFIER),
        source_repository_owner_identifier: leaf
            .claim(cert::OID_SOURCE_REPOSITORY_OWNER_IDENTIFIER),
    };
    let attestation = serde_json::json!({
        "version": 1,
        "verification_material": {
            "certificate": STANDARD.encode(&leaf_der),
            "transparency_entries": [entry_json(&entry)],
        },
        "envelope": {
            "statement": STANDARD.encode(&payload),
            "signature": STANDARD.encode(&sig),
        },
    });
    Ok(Verified {
        predicate_type,
        statement: st,
        identity,
        integrated_time: at,
        log_index: i64::try_from(entry.log_index).unwrap_or(i64::MAX),
        attestation,
    })
}
