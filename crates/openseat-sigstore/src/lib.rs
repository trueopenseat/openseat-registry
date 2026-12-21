//! Offline verification of Sigstore-signed in-toto attestations in the
//! PEP 740 attestation form (E07 story 7.2; spine AD-22: verify and serve,
//! never issue). Nothing here contacts Sigstore: a pinned trust root
//! ([`TrustRoot`]) says which Fulcio authorities, Rekor logs and CT logs
//! are trusted, and when.
//!
//! [`verify`] follows sigstore-python's DSSE verification, for Rekor v1
//! `dsse` 0.0.1 entries (what PyPI's trusted publishers produce):
//!
//! 1. the signing certificate chains to a Fulcio authority valid at the
//!    log's integration time, for code signing, with digital-signature
//!    key usage;
//! 2. it carries a valid SCT from a trusted CT log;
//! 3. the DSSE signature over the statement verifies with its key;
//! 4. the log entry agrees with the envelope and certificate, its
//!    inclusion proof reaches a checkpoint the log signed, and its SET
//!    (required: it signs the integration time) verifies; the integration
//!    time is within the certificate's validity;
//! 5. the statement is in-toto v1 with exactly one subject, the expected
//!    file name and sha256, and an expected predicate type.
//!
//! The caller then binds [`Identity`] to the publisher it trusts. The
//! spine's candidate crate (`sigstore` 0.15/0.16) is not used: it needs
//! OpenSSL or aws-lc-rs as its crypto backend (the workspace is on ring)
//! and does not check the inclusion proof or SET (story 7.2 plan).

pub mod cert;
pub mod der;
pub mod root;
#[cfg(feature = "test-signer")]
pub mod testsigner;
pub mod tlog;

pub use root::TrustRoot;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cert::Cert;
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

/// What the attestation must be about.
#[derive(Clone, Debug)]
pub struct Expect<'a> {
    pub filename: &'a str,
    pub sha256: [u8; 32],
    pub predicate_types: &'a [&'a str],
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
}

fn b64(v: &Value, what: &str) -> Result<Vec<u8>, Failure> {
    v.as_str()
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(|| fail(reason::MALFORMED, format!("{what} is not base64")))
}

/// Protobuf JSON writes int64 as a string; accept a number too.
fn int(v: &Value, what: &str) -> Result<i64, Failure> {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        .filter(|n| *n >= 0)
        .ok_or_else(|| fail(reason::MALFORMED, format!("{what} is not a count")))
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

/// Step 1: the authority whose chain verifies the leaf at `at`.
fn verify_chain<'r>(leaf: &[u8], root: &'r TrustRoot, at: i64) -> Result<&'r [Vec<u8>], Failure> {
    use rustls_pki_types::{CertificateDer, UnixTime};
    let ee_der = CertificateDer::from(leaf);
    let ee = webpki::EndEntityCert::try_from(&ee_der)
        .map_err(|e| fail(reason::CERTIFICATE, format!("not a certificate: {e}")))?;
    let time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        u64::try_from(at).unwrap_or_default(),
    ));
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

/// Step 2: an embedded SCT from a trusted CT log over the precertificate.
fn verify_sct(leaf: &Cert<'_>, chain: &[Vec<u8>], root: &TrustRoot) -> Result<(), Failure> {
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
    let mut r = list.value;
    let (total, rest) = u16_at(r).ok_or_else(|| fail(reason::SCT, "a short SCT list"))?;
    if rest.len() != total {
        return Err(fail(reason::SCT, "a short SCT list"));
    }
    r = rest;
    while !r.is_empty() {
        let (n, rest) = u16_at(r).ok_or_else(|| fail(reason::SCT, "a short SCT"))?;
        let (sct, rest) = rest
            .split_at_checked(n)
            .ok_or_else(|| fail(reason::SCT, "a short SCT"))?;
        r = rest;
        // version(1) log_id(32) timestamp(8) extensions(2+n) alg(2) sig(2+n)
        if sct.len() < 1 + 32 + 8 + 2 || sct[0] != 0 {
            continue;
        }
        let log_id = &sct[1..33];
        let ts = &sct[33..41];
        let Some((ext_len, after)) = u16_at(&sct[41..]) else {
            continue;
        };
        let Some((ext, after)) = after.split_at_checked(ext_len) else {
            continue;
        };
        let Some((_alg, after)) = after.split_at_checked(2) else {
            continue;
        };
        let Some((sig_len, after)) = u16_at(after) else {
            continue;
        };
        if after.len() != sig_len {
            continue;
        }
        let ms = u64::from_be_bytes(ts.try_into().unwrap_or_default());
        let at = i64::try_from(ms / 1000).unwrap_or(i64::MAX);
        let Some(log) = root
            .ctlogs
            .iter()
            .find(|l| l.key_id == log_id && l.valid.contains(at))
        else {
            continue;
        };
        let Some(key) = cert::spki_key(&log.spki) else {
            continue;
        };
        let mut signed = vec![0u8, 0u8];
        signed.extend_from_slice(ts);
        signed.extend_from_slice(&[0, 1]);
        signed.extend_from_slice(&issuer_key_hash);
        let Ok(len) = u32::try_from(tbs.len()) else {
            continue;
        };
        signed.extend_from_slice(&len.to_be_bytes()[1..]);
        signed.extend_from_slice(&tbs);
        signed.extend_from_slice(&u16::try_from(ext.len()).unwrap_or_default().to_be_bytes());
        signed.extend_from_slice(ext);
        if cert::verify_signature(&key, &signed, after) {
            return Ok(());
        }
    }
    Err(fail(reason::SCT, "no SCT from a trusted CT log verifies"))
}

/// Step 4: the Rekor v1 entry.
fn verify_tlog(
    entry: &Value,
    leaf_der: &[u8],
    payload: &[u8],
    sig: &[u8],
    root: &TrustRoot,
) -> Result<(i64, i64), Failure> {
    let tl = |d: &str| fail(reason::TRANSPARENCY_LOG, d);
    let kind = &entry["kindVersion"];
    if kind["kind"] != "dsse" || kind["version"] != "0.0.1" {
        return Err(fail(
            reason::UNSUPPORTED,
            format!(
                "transparency log entries of kind {}/{} are not verified by this release (Rekor v1 dsse 0.0.1 only)",
                kind["kind"], kind["version"]
            ),
        ));
    }
    let integrated = int(&entry["integratedTime"], "integratedTime")?;
    let log_index = int(&entry["logIndex"], "logIndex")?;
    let key_id = b64(&entry["logId"]["keyId"], "logId.keyId")?;
    let log = root
        .tlogs
        .iter()
        .find(|l| l.key_id == key_id && l.valid.contains(integrated))
        .ok_or_else(|| tl("the entry is not from a log trusted at its integration time"))?;
    let key = cert::spki_key(&log.spki).ok_or_else(|| tl("the log's key cannot be read"))?;
    let body_b64 = entry["canonicalizedBody"]
        .as_str()
        .ok_or_else(|| fail(reason::MALFORMED, "canonicalizedBody is missing"))?;
    let body = b64(&entry["canonicalizedBody"], "canonicalizedBody")?;
    let b: Value = serde_json::from_slice(&body).map_err(|_| tl("the entry body is not JSON"))?;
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
    // Inclusion proof and its checkpoint.
    let p = &entry["inclusionProof"];
    if !p.is_object() {
        return Err(tl("the entry has no inclusion proof"));
    }
    let index = int(&p["logIndex"], "inclusionProof.logIndex")?;
    let size = int(&p["treeSize"], "inclusionProof.treeSize")?;
    let root_hash = b64(&p["rootHash"], "inclusionProof.rootHash")?;
    let hashes = p["hashes"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if hashes.len() > MAX_PROOF_HASHES {
        return Err(tl("the inclusion proof is too long"));
    }
    let mut proof = Vec::with_capacity(hashes.len());
    for h in hashes {
        let h: [u8; 32] = b64(h, "inclusionProof.hashes")?
            .try_into()
            .map_err(|_| fail(reason::MALFORMED, "an inclusion proof hash is not 32 bytes"))?;
        proof.push(h);
    }
    let leaf = tlog::leaf_hash(&body);
    if !tlog::verify_inclusion(index as u64, size as u64, &leaf, &proof, &root_hash) {
        return Err(tl("the inclusion proof does not reach the root hash"));
    }
    let envelope = p["checkpoint"]["envelope"]
        .as_str()
        .ok_or_else(|| tl("the inclusion proof has no checkpoint"))?;
    let cp = tlog::verify_checkpoint(envelope, &key_id, &key)
        .ok_or_else(|| tl("the checkpoint is not signed by the log"))?;
    if cp.size != size as u64 || cp.root != root_hash {
        return Err(tl("the checkpoint is not the inclusion proof's tree"));
    }
    // The SET: the log's signature over the integration time, the only
    // time source of a Rekor v1 entry (sigstore-python counts the time
    // only with a verified promise). Without it the time that dates the
    // certificate's validity would be the uploader's word.
    let set = entry["inclusionPromise"]["signedEntryTimestamp"]
        .as_str()
        .ok_or_else(|| {
            tl("the entry has no signed entry timestamp: its integration time is unverified")
        })?;
    let set = STANDARD
        .decode(set)
        .map_err(|_| fail(reason::MALFORMED, "signedEntryTimestamp is not base64"))?;
    let payload = tlog::set_payload(body_b64, integrated, &hex::encode(&key_id), log_index);
    if !cert::verify_signature(&key, &payload, &set) {
        return Err(tl("the signed entry timestamp does not verify"));
    }
    Ok((integrated, log_index))
}

/// Verifies one PEP 740 attestation object against `root` and `expect`.
pub fn verify(att: &Value, root: &TrustRoot, expect: &Expect<'_>) -> Result<Verified, Failure> {
    if att["version"] != 1 {
        return Err(fail(reason::MALFORMED, "not a version 1 attestation"));
    }
    let vm = &att["verification_material"];
    let leaf_der = b64(&vm["certificate"], "verification_material.certificate")?;
    let entries = vm["transparency_entries"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let [entry] = entries else {
        return Err(fail(
            reason::MALFORMED,
            "an attestation holds exactly one transparency entry",
        ));
    };
    let payload = b64(&att["envelope"]["statement"], "envelope.statement")?;
    let sig = b64(&att["envelope"]["signature"], "envelope.signature")?;
    let leaf = Cert::parse(&leaf_der)
        .ok_or_else(|| fail(reason::CERTIFICATE, "the certificate cannot be read"))?;

    // The log's integration time is the time of signing (Rekor v1).
    let integrated = int(&entry["integratedTime"], "integratedTime")?;
    let chain = verify_chain(&leaf_der, root, integrated)?;
    verify_sct(&leaf, chain, root)?;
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
    let key = leaf.public_key().ok_or_else(|| {
        fail(
            reason::CERTIFICATE,
            "the certificate's key type is not supported",
        )
    })?;
    if !cert::verify_signature(&key, &pae(INTOTO_PAYLOAD_TYPE, &payload), &sig) {
        return Err(fail(
            reason::SIGNATURE,
            "the signature does not verify with the certificate",
        ));
    }

    // Step 4.
    let (integrated, log_index) = verify_tlog(entry, &leaf_der, &payload, &sig, root)?;
    if integrated < leaf.not_before || integrated > leaf.not_after {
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
                "the subject `{}` is not the file `{}`",
                subject["name"].as_str().unwrap_or_default(),
                expect.filename
            ),
        ));
    }
    if subject["digest"]["sha256"].as_str() != Some(hex::encode(expect.sha256).as_str()) {
        return Err(fail(
            reason::SUBJECT,
            "the subject's sha256 is not the file's",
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
    };
    Ok(Verified {
        predicate_type,
        statement: st,
        identity,
        integrated_time: integrated,
        log_index,
    })
}
