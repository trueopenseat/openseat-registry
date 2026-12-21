//! A local Sigstore for tests (feature `test-signer`): a Fulcio-like CA,
//! a CT log and a Rekor v1 log, with the trust root that trusts them. It
//! signs PEP 740 attestations the way sigstore-python does (a short-lived
//! code-signing certificate with Fulcio's claim extensions and an embedded
//! SCT; a DSSE envelope; a `dsse` 0.0.1 log entry with an inclusion proof,
//! a signed checkpoint and a SET). Never shipped: no server links it.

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

/// Who the test certificate says signed (Fulcio's GitHub claims).
#[derive(Clone, Debug)]
pub struct Signer {
    pub issuer: String,
    pub san: String,
    pub source_repository_uri: String,
    pub build_signer_uri: String,
    pub build_config_uri: String,
    pub source_repository_ref: String,
}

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

fn utf8_ext(dotted: &str, v: &str) -> CustomExtension {
    let arcs: Vec<u64> = dotted.split('.').filter_map(|a| a.parse().ok()).collect();
    CustomExtension::from_oid_content(&arcs, der::encode(der::UTF8_STRING, v.as_bytes()))
}

pub struct TestSigstore {
    ca_params: CertificateParams,
    ca_key: KeyPair,
    ca_der: Vec<u8>,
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

impl TestSigstore {
    pub fn new() -> Self {
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("CA key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("params");
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::OrganizationName, "sigstore.test");
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "sigstore-test-root");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.not_before = time::OffsetDateTime::from_unix_timestamp(1_577_836_800).expect("t");
        ca_params.not_after = time::OffsetDateTime::from_unix_timestamp(4_102_444_800).expect("t");
        let ca_der = ca_params.self_signed(&ca_key).expect("CA").der().to_vec();
        TestSigstore {
            ca_params,
            ca_key,
            ca_der,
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
            "tlogs": [log(self.rekor_spki(), "https://rekor.sigstore.test")],
            "certificateAuthorities": [{
                "subject": { "organization": "sigstore.test", "commonName": "sigstore-test-root" },
                "uri": "https://fulcio.sigstore.test",
                "certChain": { "certificates": [ { "rawBytes": STANDARD.encode(&self.ca_der) } ] },
                "validFor": { "start": "2020-01-01T00:00:00Z" }
            }],
            "ctlogs": [log(self.ct_spki(), "https://ctfe.sigstore.test")]
        })
        .to_string()
    }

    /// A Fulcio-like leaf for `key`, with an embedded SCT, valid for ten
    /// minutes from `at` - 60 s.
    fn leaf(&self, s: &Signer, pk8: &[u8], at: i64) -> Vec<u8> {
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
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        p.subject_alt_names = vec![SanType::URI(s.san.as_str().try_into().expect("a URI SAN"))];
        p.custom_extensions = vec![
            utf8_ext(crate::cert::OID_FULCIO_ISSUER_V2, &s.issuer),
            utf8_ext(crate::cert::OID_BUILD_SIGNER_URI, &s.build_signer_uri),
            utf8_ext(
                crate::cert::OID_SOURCE_REPOSITORY_URI,
                &s.source_repository_uri,
            ),
            utf8_ext(crate::cert::OID_BUILD_CONFIG_URI, &s.build_config_uri),
            utf8_ext(
                crate::cert::OID_SOURCE_REPOSITORY_REF,
                &s.source_repository_ref,
            ),
        ];
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let pre = p.signed_by(&key, &issuer).expect("precert").der().to_vec();
        let tbs = Cert::parse(&pre)
            .and_then(|c| c.tbs_without_sct())
            .expect("a TBS");
        // The SCT over the precertificate (RFC 6962 3.2).
        let ts = (u64::try_from(at).unwrap_or_default() * 1000).to_be_bytes();
        let issuer_key_hash = Sha256::digest(
            Cert::parse(&self.ca_der)
                .map(|c| c.spki.to_vec())
                .unwrap_or_default(),
        );
        let mut signed = vec![0u8, 0u8];
        signed.extend_from_slice(&ts);
        signed.extend_from_slice(&[0, 1]);
        signed.extend_from_slice(&issuer_key_hash);
        signed.extend_from_slice(&(tbs.len() as u32).to_be_bytes()[1..]);
        signed.extend_from_slice(&tbs);
        signed.extend_from_slice(&[0, 0]);
        let sig = sign(&self.ct, &signed);
        let mut sct = vec![0u8];
        sct.extend_from_slice(&Sha256::digest(self.ct_spki()));
        sct.extend_from_slice(&ts);
        sct.extend_from_slice(&[0, 0, 4, 3]);
        sct.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        sct.extend_from_slice(&sig);
        let mut list = ((sct.len() + 2) as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&(sct.len() as u16).to_be_bytes());
        list.extend_from_slice(&sct);
        p.custom_extensions.push(CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2],
            der::encode(der::OCTET_STRING, &list),
        ));
        let leaf = p.signed_by(&key, &issuer).expect("leaf").der().to_vec();
        assert_eq!(
            Cert::parse(&leaf).and_then(|c| c.tbs_without_sct()),
            Some(tbs),
            "the SCT extension must be the only difference"
        );
        leaf
    }

    /// A PEP 740 attestation object for `req`.
    pub fn attest(&self, req: &Sign<'_>) -> Value {
        let at = req.integrated_time.unwrap_or_else(now);
        let (key, pk8) = p256();
        let leaf = self.leaf(req.signer, &pk8, at);
        let statement = req.statement.clone().unwrap_or_else(|| json!({
            "_type": crate::INTOTO_STATEMENT_V1,
            "subject": [{ "name": req.filename, "digest": { "sha256": hex::encode(req.sha256) } }],
            "predicateType": req.predicate_type,
            "predicate": null,
        }))
        .to_string()
        .into_bytes();
        let sig = sign(&key, &crate::pae(crate::INTOTO_PAYLOAD_TYPE, &statement));
        self.attestation(&leaf, &statement, &sig, at)
    }

    /// The attestation object for a certificate, statement and signature
    /// as given, logged by this Rekor (for tests that alter one part).
    pub fn attestation(&self, leaf: &[u8], statement: &[u8], sig: &[u8], at: i64) -> Value {
        let body = json!({
            "apiVersion": "0.0.1",
            "kind": "dsse",
            "spec": {
                "envelopeHash": { "algorithm": "sha256", "value": hex::encode(Sha256::digest(statement)) },
                "payloadHash": { "algorithm": "sha256", "value": hex::encode(Sha256::digest(statement)) },
                "signatures": [{
                    "signature": STANDARD.encode(sig),
                    "verifier": STANDARD.encode(crate::pem(leaf)),
                }],
            },
        })
        .to_string();
        let body_b64 = STANDARD.encode(&body);
        // A log of five leaves; ours is the fourth.
        let mut leaves: Vec<[u8; 32]> = (0..5u8).map(|i| tlog::leaf_hash(&[i])).collect();
        leaves[3] = tlog::leaf_hash(body.as_bytes());
        let root = tlog::merkle_root(&leaves);
        let proof = tlog::merkle_proof(&leaves, 3);
        let key_id: Vec<u8> = Sha256::digest(self.rekor_spki()).to_vec();
        let note = format!("rekor.sigstore.test - 1\n5\n{}\n", STANDARD.encode(root));
        let mut hinted = key_id[..4].to_vec();
        hinted.extend(sign(&self.rekor, note.as_bytes()));
        let envelope = format!(
            "{note}\n\u{2014} rekor.sigstore.test {}\n",
            STANDARD.encode(hinted)
        );
        let log_index = self.log_index.fetch_add(1, Ordering::SeqCst) as i64;
        let set = sign(
            &self.rekor,
            &tlog::set_payload(&body_b64, at, &hex::encode(&key_id), log_index),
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
                        "logIndex": "3",
                        "rootHash": STANDARD.encode(root),
                        "treeSize": "5",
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
