//! A local Sigstore for tests (feature `test-signer`): a Fulcio-like CA
//! (a root and an intermediate, as Fulcio's chain is), a CT log and a
//! Rekor v1 log, with the trust root that trusts them. It signs PEP 740
//! attestations the way sigstore-python does: a short-lived code-signing
//! certificate with Fulcio's claim extensions and an embedded SCT; a DSSE
//! envelope; a `dsse` 0.0.1 log entry whose `envelopeHash` is the hash of
//! the envelope as sigstore-python submits it, with an inclusion proof at
//! a position that varies per entry, a signed checkpoint and a SET. Tests
//! turn [`Knobs`] to make each part bad. Never shipped: no server links it.

use crate::cert::Cert;
use crate::{der, tlog};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};

/// Who the test certificate says signed (Fulcio's claims).
#[derive(Clone, Debug)]
pub struct Signer {
    pub issuer: String,
    pub san: String,
    pub source_repository_uri: String,
    pub build_signer_uri: String,
    pub build_config_uri: String,
    pub source_repository_ref: String,
    /// GitHub `repository_id` / GitLab `project_id`.
    pub source_repository_identifier: String,
    /// GitHub `repository_owner_id` / GitLab `namespace_id`.
    pub source_repository_owner_identifier: String,
}

/// The repository and owner ids [`Signer::github`] and
/// [`Signer::gitlab`] record unless a test sets others.
pub const REPOSITORY_ID: &str = "1001";
pub const OWNER_ID: &str = "1000";

impl Signer {
    /// A GitHub Actions workflow `workflow` of `repository` at `git_ref`,
    /// with tokens from `issuer`.
    pub fn github(issuer: &str, repository: &str, workflow: &str, git_ref: &str) -> Self {
        let wf = format!("https://github.com/{repository}/.github/workflows/{workflow}@{git_ref}");
        Signer {
            issuer: issuer.to_owned(),
            san: wf.clone(),
            source_repository_uri: format!("https://github.com/{repository}"),
            build_signer_uri: wf.clone(),
            build_config_uri: wf,
            source_repository_ref: git_ref.to_owned(),
            source_repository_identifier: REPOSITORY_ID.to_owned(),
            source_repository_owner_identifier: OWNER_ID.to_owned(),
        }
    }

    /// A GitLab CI pipeline of `project_path` from `ci_config` (a path in
    /// the project) on branch `branch`, as Fulcio records it for
    /// gitlab.com.
    pub fn gitlab(issuer: &str, project_path: &str, ci_config: &str, branch: &str) -> Self {
        let cfg = format!("https://gitlab.com/{project_path}//{ci_config}@refs/heads/{branch}");
        Signer {
            issuer: issuer.to_owned(),
            san: cfg.clone(),
            source_repository_uri: format!("https://gitlab.com/{project_path}"),
            build_signer_uri: cfg.clone(),
            build_config_uri: cfg,
            source_repository_ref: format!("refs/heads/{branch}"),
            source_repository_identifier: REPOSITORY_ID.to_owned(),
            source_repository_owner_identifier: OWNER_ID.to_owned(),
        }
    }
}

/// The SCT a test certificate carries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Sct {
    /// A valid SCT from the trusted CT log.
    #[default]
    Valid,
    /// No SCT extension at all.
    Absent,
    /// Signed by a CT key the trust root does not hold (same log id).
    UntrustedKey,
    /// Signed over another certificate's TBS.
    WrongTbs,
    /// Declaring an algorithm that is not the log's (RSA/SHA-256).
    WrongAlgorithm,
    /// Dated an hour before the certificate was issued.
    Stale,
}

/// Knobs a test turns to make one part of an attestation bad.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Knobs {
    pub sct: Sct,
    /// The leaf's key usage includes digitalSignature.
    pub digital_signature: bool,
    /// The leaf's extended key usage is codeSigning (else serverAuth).
    pub code_signing: bool,
    /// The leaf carries the source repository URI extension twice (the
    /// second naming another repository).
    pub duplicate_extension: bool,
    /// The DSSE payload type signed (and logged) instead of in-toto's.
    pub payload_type: Option<String>,
    /// Omit these Fulcio claim extensions (dotted OIDs).
    pub omit_claims: Vec<&'static str>,
}

impl Default for Knobs {
    fn default() -> Self {
        Knobs {
            sct: Sct::Valid,
            digital_signature: true,
            code_signing: true,
            duplicate_extension: false,
            payload_type: None,
            omit_claims: Vec::new(),
        }
    }
}

/// What to sign, with knobs tests turn to make bad attestations.
#[derive(Clone, Debug)]
pub struct Sign<'a> {
    pub filename: &'a str,
    pub sha256: [u8; 32],
    pub predicate_type: &'a str,
    pub signer: &'a Signer,
    /// Rekor's integration time (default: now).
    pub integrated_time: Option<i64>,
    /// A statement to sign instead of the one made from the fields above.
    pub statement: Option<Value>,
    pub knobs: Knobs,
}

/// How the log entry of [`TestSigstore::attestation_logged`] is made bad.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogKnobs {
    /// The body's payload hash is of these bytes, not the statement.
    pub payload_hash_of: Option<Vec<u8>>,
    /// The checkpoint is a validly signed one of the tree grown by a leaf
    /// (another size and root than the proof's).
    pub checkpoint_of_other_tree: bool,
    /// The checkpoint is signed by another key, with the log's key hint.
    pub checkpoint_untrusted_key: bool,
    /// The checkpoint's origin line names another log.
    pub checkpoint_origin: Option<String>,
    /// The checkpoint's signature line names another signer.
    pub checkpoint_signer: Option<String>,
    /// The proof's index is past the entry's log index (a consistent
    /// proof in a larger tree).
    pub proof_index_past_log_index: bool,
}

fn p256() -> (EcdsaKeyPair, Vec<u8>) {
    let rng = SystemRandom::new();
    let pk8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("key");
    let k =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pk8.as_ref(), &rng).expect("key");
    (k, pk8.as_ref().to_vec())
}

/// The DER SubjectPublicKeyInfo of a P-256 point.
pub fn p256_spki(point: &[u8]) -> Vec<u8> {
    let mut out =
        hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap_or_default();
    out.extend_from_slice(point);
    out
}

fn sign(k: &EcdsaKeyPair, msg: &[u8]) -> Vec<u8> {
    k.sign(&SystemRandom::new(), msg)
        .expect("signature")
        .as_ref()
        .to_vec()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}

fn arcs(dotted: &str) -> Vec<u64> {
    dotted.split('.').filter_map(|a| a.parse().ok()).collect()
}

fn utf8_ext(dotted: &str, v: &str) -> CustomExtension {
    CustomExtension::from_oid_content(&arcs(dotted), der::encode(der::UTF8_STRING, v.as_bytes()))
}

/// The DSSE envelope JSON as sigstore-python submits it to Rekor (Python
/// `json.dumps` of the protobuf JSON form): what `envelopeHash` hashes.
pub fn envelope_json(payload_type: &str, statement: &[u8], sig: &[u8]) -> String {
    format!(
        "{{\"payload\": \"{}\", \"payloadType\": \"{}\", \"signatures\": [{{\"sig\": \"{}\"}}]}}",
        STANDARD.encode(statement),
        payload_type,
        STANDARD.encode(sig)
    )
}

fn ca_params(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name
        .push(DnType::OrganizationName, "sigstore.test");
    p.distinguished_name.push(DnType::CommonName, cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p.not_before = time::OffsetDateTime::from_unix_timestamp(1_577_836_800).expect("t");
    p.not_after = time::OffsetDateTime::from_unix_timestamp(4_102_444_800).expect("t");
    p
}

pub struct TestSigstore {
    inter_params: CertificateParams,
    inter_key: KeyPair,
    inter_der: Vec<u8>,
    root_der: Vec<u8>,
    ct: EcdsaKeyPair,
    rekor: EcdsaKeyPair,
    serial: AtomicU64,
    log_index: AtomicU64,
}

impl Default for TestSigstore {
    fn default() -> Self {
        Self::new()
    }
}

/// The log's host, as its base URL and checkpoint origin name it.
pub const REKOR_HOST: &str = "rekor.sigstore.test";

impl TestSigstore {
    pub fn new() -> Self {
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("CA key");
        let root_params = ca_params("sigstore-test-root");
        let root_cert = root_params.self_signed(&root_key).expect("CA");
        let root_der = root_cert.der().to_vec();
        let inter_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("CA key");
        // As Fulcio's intermediate, it is for code signing.
        let mut inter_params = ca_params("sigstore-test-intermediate");
        inter_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        inter_params.use_authority_key_identifier_extension = true;
        let root_issuer = Issuer::from_params(&root_params, &root_key);
        let inter_der = inter_params
            .signed_by(&inter_key, &root_issuer)
            .expect("intermediate")
            .der()
            .to_vec();
        TestSigstore {
            inter_params,
            inter_key,
            inter_der,
            root_der,
            ct: p256().0,
            rekor: p256().0,
            serial: AtomicU64::new(1),
            log_index: AtomicU64::new(1000),
        }
    }

    fn ct_spki(&self) -> Vec<u8> {
        p256_spki(self.ct.public_key().as_ref())
    }

    fn rekor_spki(&self) -> Vec<u8> {
        p256_spki(self.rekor.public_key().as_ref())
    }

    /// The `trusted_root.json` that trusts this Sigstore (and nothing
    /// else).
    pub fn trusted_root_json(&self) -> String {
        let log = |spki: Vec<u8>, url: &str| {
            json!({
                "baseUrl": url,
                "hashAlgorithm": "SHA2_256",
                "publicKey": {
                    "rawBytes": STANDARD.encode(&spki),
                    "keyDetails": "PKIX_ECDSA_P256_SHA_256",
                    "validFor": { "start": "2020-01-01T00:00:00Z" }
                },
                "logId": { "keyId": STANDARD.encode(Sha256::digest(&spki)) }
            })
        };
        json!({
            "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
            "tlogs": [log(self.rekor_spki(), &format!("https://{REKOR_HOST}"))],
            "certificateAuthorities": [{
                "subject": { "organization": "sigstore.test", "commonName": "sigstore-test-root" },
                "uri": "https://fulcio.sigstore.test",
                "certChain": { "certificates": [
                    { "rawBytes": STANDARD.encode(&self.inter_der) },
                    { "rawBytes": STANDARD.encode(&self.root_der) },
                ] },
                "validFor": { "start": "2020-01-01T00:00:00Z" }
            }],
            "ctlogs": [log(self.ct_spki(), "https://ctfe.sigstore.test")]
        })
        .to_string()
    }

    /// The SCT list extension value of `tbs` (RFC 6962 3.2) as `knob` has
    /// it.
    fn sct_list(&self, tbs: &[u8], at: i64, knob: Sct) -> Vec<u8> {
        let at = if knob == Sct::Stale { at - 3600 } else { at };
        let ts = (u64::try_from(at).unwrap_or_default() * 1000).to_be_bytes();
        let issuer_key_hash = Sha256::digest(
            Cert::parse(&self.inter_der)
                .map(|c| c.spki.to_vec())
                .unwrap_or_default(),
        );
        let mut signed = vec![0u8, 0u8];
        signed.extend_from_slice(&ts);
        signed.extend_from_slice(&[0, 1]);
        signed.extend_from_slice(&issuer_key_hash);
        let other_tbs;
        let tbs = if knob == Sct::WrongTbs {
            other_tbs = [tbs, b"other"].concat();
            &other_tbs
        } else {
            tbs
        };
        signed.extend_from_slice(&(tbs.len() as u32).to_be_bytes()[1..]);
        signed.extend_from_slice(tbs);
        signed.extend_from_slice(&[0, 0]);
        let sig = if knob == Sct::UntrustedKey {
            sign(&p256().0, &signed)
        } else {
            sign(&self.ct, &signed)
        };
        let mut sct = vec![0u8];
        sct.extend_from_slice(&Sha256::digest(self.ct_spki()));
        sct.extend_from_slice(&ts);
        sct.extend_from_slice(&[0, 0]);
        if knob == Sct::WrongAlgorithm {
            sct.extend_from_slice(&[4, 1]);
        } else {
            sct.extend_from_slice(&[4, 3]);
        }
        sct.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        sct.extend_from_slice(&sig);
        let mut list = ((sct.len() + 2) as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&(sct.len() as u16).to_be_bytes());
        list.extend_from_slice(&sct);
        list
    }

    /// A Fulcio-like leaf for `key`, with an embedded SCT, valid for ten
    /// minutes from `at` - 60 s.
    fn leaf(&self, s: &Signer, pk8: &[u8], at: i64, k: &Knobs) -> Vec<u8> {
        let key = KeyPair::try_from(pk8).expect("leaf key");
        let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
        p.distinguished_name = DistinguishedName::new();
        p.serial_number = Some(SerialNumber::from(
            self.serial
                .fetch_add(1, Ordering::SeqCst)
                .to_be_bytes()
                .to_vec(),
        ));
        p.not_before = time::OffsetDateTime::from_unix_timestamp(at - 60).expect("t");
        p.not_after = time::OffsetDateTime::from_unix_timestamp(at + 540).expect("t");
        // Fulcio's leaves name their issuer's key (RFC 5280 4.2.1.1);
        // sigstore-python requires it (review G6).
        p.use_authority_key_identifier_extension = true;
        p.key_usages = if k.digital_signature {
            vec![KeyUsagePurpose::DigitalSignature]
        } else {
            vec![KeyUsagePurpose::KeyEncipherment]
        };
        p.extended_key_usages = if k.code_signing {
            vec![ExtendedKeyUsagePurpose::CodeSigning]
        } else {
            vec![ExtendedKeyUsagePurpose::ServerAuth]
        };
        p.subject_alt_names = vec![SanType::URI(s.san.as_str().try_into().expect("a URI SAN"))];
        use crate::cert as c;
        let claims = [
            (c::OID_FULCIO_ISSUER_V2, &s.issuer),
            (c::OID_BUILD_SIGNER_URI, &s.build_signer_uri),
            (c::OID_SOURCE_REPOSITORY_URI, &s.source_repository_uri),
            (c::OID_SOURCE_REPOSITORY_REF, &s.source_repository_ref),
            (
                c::OID_SOURCE_REPOSITORY_IDENTIFIER,
                &s.source_repository_identifier,
            ),
            (
                c::OID_SOURCE_REPOSITORY_OWNER_IDENTIFIER,
                &s.source_repository_owner_identifier,
            ),
            (c::OID_BUILD_CONFIG_URI, &s.build_config_uri),
        ];
        p.custom_extensions = claims
            .iter()
            .filter(|(oid, _)| !k.omit_claims.contains(oid))
            .map(|(oid, v)| utf8_ext(oid, v))
            .collect();
        // Fulcio still writes the deprecated raw-string issuer (1.1) beside
        // 1.8, and sigstore-python's identity policy reads it (review G6).
        if !k.omit_claims.contains(&c::OID_FULCIO_ISSUER_V1) {
            p.custom_extensions.push(CustomExtension::from_oid_content(
                &arcs(c::OID_FULCIO_ISSUER_V1),
                s.issuer.as_bytes().to_vec(),
            ));
        }
        if k.duplicate_extension {
            p.custom_extensions.push(utf8_ext(
                c::OID_SOURCE_REPOSITORY_URI,
                "https://github.com/mallory/evil",
            ));
        }
        let issuer = Issuer::from_params(&self.inter_params, &self.inter_key);
        let pre = p.signed_by(&key, &issuer).expect("precert").der().to_vec();
        if k.sct == Sct::Absent {
            return pre;
        }
        let tbs = Cert::parse(&pre)
            .and_then(|c| c.tbs_without_sct())
            .or_else(|| raw_tbs(&pre))
            .expect("a TBS");
        let list = self.sct_list(&tbs, at, k.sct);
        p.custom_extensions.push(CustomExtension::from_oid_content(
            &arcs(c::OID_SCT_LIST),
            der::encode(der::OCTET_STRING, &list),
        ));
        p.signed_by(&key, &issuer).expect("leaf").der().to_vec()
    }

    /// A PEP 740 attestation object for `req`.
    pub fn attest(&self, req: &Sign<'_>) -> Value {
        let at = req.integrated_time.unwrap_or_else(now);
        let (key, pk8) = p256();
        let leaf = self.leaf(req.signer, &pk8, at, &req.knobs);
        let statement = req.statement.clone().unwrap_or_else(|| json!({
            "_type": crate::INTOTO_STATEMENT_V1,
            "subject": [{ "name": req.filename, "digest": { "sha256": hex::encode(req.sha256) } }],
            "predicateType": req.predicate_type,
            "predicate": null,
        }))
        .to_string()
        .into_bytes();
        let payload_type = req
            .knobs
            .payload_type
            .as_deref()
            .unwrap_or(crate::INTOTO_PAYLOAD_TYPE);
        let sig = sign(&key, &crate::pae(payload_type, &statement));
        self.attestation_logged(
            &leaf,
            &statement,
            &sig,
            at,
            payload_type,
            &LogKnobs::default(),
        )
    }

    /// The attestation object for a certificate, statement and signature
    /// as given, logged by this Rekor (for tests that alter one part).
    pub fn attestation(&self, leaf: &[u8], statement: &[u8], sig: &[u8], at: i64) -> Value {
        self.attestation_logged(
            leaf,
            statement,
            sig,
            at,
            crate::INTOTO_PAYLOAD_TYPE,
            &LogKnobs::default(),
        )
    }

    /// [`TestSigstore::attestation`] with the log entry made bad as `k`
    /// says (every other part valid and log-signed).
    pub fn attestation_logged(
        &self,
        leaf: &[u8],
        statement: &[u8],
        sig: &[u8],
        at: i64,
        payload_type: &str,
        k: &LogKnobs,
    ) -> Value {
        let hashed = k.payload_hash_of.as_deref().unwrap_or(statement);
        let body = json!({
            "apiVersion": "0.0.1",
            "kind": "dsse",
            "spec": {
                "envelopeHash": { "algorithm": "sha256",
                    "value": hex::encode(Sha256::digest(envelope_json(payload_type, statement, sig))) },
                "payloadHash": { "algorithm": "sha256", "value": hex::encode(Sha256::digest(hashed)) },
                "signatures": [{
                    "signature": STANDARD.encode(sig),
                    "verifier": STANDARD.encode(crate::pem(leaf)),
                }],
            },
        })
        .to_string();
        let body_b64 = STANDARD.encode(&body);
        let log_index = self.log_index.fetch_add(1, Ordering::SeqCst);
        // A shard whose size and our position vary with the index (the
        // log-wide index is past the shard's), as Rekor's shards do.
        let mut size = 5 + (log_index % 4) as usize;
        let mut index = (log_index % size as u64) as usize;
        if k.proof_index_past_log_index {
            size = log_index as usize + 2;
            index = log_index as usize + 1;
        }
        let mut leaves: Vec<[u8; 32]> = (0..size)
            .map(|i| tlog::leaf_hash(&i.to_be_bytes()))
            .collect();
        leaves[index] = tlog::leaf_hash(body.as_bytes());
        let root = tlog::merkle_root(&leaves);
        let proof = tlog::merkle_proof(&leaves, index);
        let key_id: Vec<u8> = Sha256::digest(self.rekor_spki()).to_vec();
        let (cp_size, cp_root) = if k.checkpoint_of_other_tree {
            let mut grown = leaves.clone();
            grown.push(tlog::leaf_hash(b"later"));
            (grown.len(), tlog::merkle_root(&grown))
        } else {
            (size, root)
        };
        let origin = k
            .checkpoint_origin
            .clone()
            .unwrap_or_else(|| format!("{REKOR_HOST} - 1"));
        let note = format!("{origin}\n{cp_size}\n{}\n", STANDARD.encode(cp_root));
        let mut hinted = key_id[..4].to_vec();
        if k.checkpoint_untrusted_key {
            hinted.extend(sign(&p256().0, note.as_bytes()));
        } else {
            hinted.extend(sign(&self.rekor, note.as_bytes()));
        }
        let signer = k.checkpoint_signer.as_deref().unwrap_or(REKOR_HOST);
        let envelope = format!("{note}\n\u{2014} {signer} {}\n", STANDARD.encode(hinted));
        let at_u = u64::try_from(at).unwrap_or_default();
        let set = sign(
            &self.rekor,
            &tlog::set_payload(&body_b64, at_u, &hex::encode(&key_id), log_index),
        );
        json!({
            "version": 1,
            "verification_material": {
                "certificate": STANDARD.encode(leaf),
                "transparency_entries": [{
                    "logIndex": log_index.to_string(),
                    "logId": { "keyId": STANDARD.encode(&key_id) },
                    "kindVersion": { "kind": "dsse", "version": "0.0.1" },
                    "integratedTime": at.to_string(),
                    "inclusionPromise": { "signedEntryTimestamp": STANDARD.encode(set) },
                    "inclusionProof": {
                        "logIndex": index.to_string(),
                        "rootHash": STANDARD.encode(root),
                        "treeSize": size.to_string(),
                        "hashes": proof.iter().map(|h| STANDARD.encode(h)).collect::<Vec<_>>(),
                        "checkpoint": { "envelope": envelope },
                    },
                    "canonicalizedBody": body_b64,
                }],
            },
            "envelope": {
                "statement": STANDARD.encode(statement),
                "signature": STANDARD.encode(sig),
            },
        })
    }
}

/// The TBS of a certificate the strict parser refuses (a test's
/// duplicate extension), for its SCT.
fn raw_tbs(der_bytes: &[u8]) -> Option<Vec<u8>> {
    let (cert, _) = der::expect(der_bytes, der::SEQUENCE)?;
    let (tbs, _) = der::expect(cert.value, der::SEQUENCE)?;
    Some(tbs.raw.to_vec())
}
