//! Story 7.2: PEP 740 attestations verify offline, and every tampered part
//! is refused with its reason. The real fixtures are `sampleproject` 4.0.0
//! as PyPI serves it (files.pythonhosted.org, and its Integrity API
//! provenance), signed by Sigstore's public-good instance from
//! `pypa/sampleproject`'s release workflow; they verify against the pinned
//! public-good trust root with no network. Every rejection path has a
//! case below with a bundle tampered in that part (code review 7.2), real
//! where the real bundle can be altered without breaking an earlier
//! check, else signed by the local test Sigstore with one part made bad.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use openseat_sigstore::testsigner::{LogKnobs, Sct, Sign, Signer, TestSigstore};
use openseat_sigstore::{
    Expect, Failure, PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1, TrustRoot, reason, verify,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PREDICATES: &[&str] = &[PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1];
const WHEEL: &str = "sampleproject-4.0.0-py3-none-any.whl";
const SDIST: &str = "sampleproject-4.0.0.tar.gz";
const ENTRY: [&str; 3] = ["verification_material", "transparency_entries", "0"];

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn real(name: &str) -> (Value, [u8; 32]) {
    let prov: Value = serde_json::from_slice(&data(&format!("{name}.provenance"))).unwrap();
    let att = prov["attestation_bundles"][0]["attestations"][0].clone();
    (att, Sha256::digest(data(name)).into())
}

fn public_good() -> TrustRoot {
    TrustRoot::public_good().unwrap()
}

fn expect(filename: &str, sha256: [u8; 32]) -> Expect<'_> {
    Expect {
        filename,
        digest: openseat_sigstore::SubjectDigest::Sha256(sha256),
        predicate_types: PREDICATES,
    }
}

fn failure(att: &Value, root: &TrustRoot, e: &Expect<'_>) -> Failure {
    verify(att, root, e).expect_err("refused")
}

fn refused(att: &Value, root: &TrustRoot, e: &Expect<'_>) -> &'static str {
    failure(att, root, e).reason
}

/// The value at `path` (numbers index arrays).
fn at<'v>(v: &'v mut Value, path: &[&str]) -> &'v mut Value {
    let mut v = v;
    for p in path {
        v = match p.parse::<usize>() {
            Ok(i) => &mut v[i],
            Err(_) => &mut v[*p],
        };
    }
    v
}

fn entry_path(rest: &[&'static str]) -> Vec<&'static str> {
    ENTRY.iter().copied().chain(rest.iter().copied()).collect()
}

/// Rewrites a base64 field of the attestation with `f`.
fn alter(att: &Value, path: &[&str], f: impl Fn(&mut Vec<u8>)) -> Value {
    let mut a = att.clone();
    let v = at(&mut a, path);
    let mut bytes = STANDARD.decode(v.as_str().unwrap()).unwrap();
    f(&mut bytes);
    *v = Value::from(STANDARD.encode(bytes));
    a
}

/// Sets a JSON field of the attestation.
fn set(att: &Value, path: &[&str], to: Value) -> Value {
    let mut a = att.clone();
    *at(&mut a, path) = to;
    a
}

/// The public-good root with its JSON changed by `f`.
fn public_good_with(f: impl Fn(&mut Value)) -> TrustRoot {
    let mut v: Value = serde_json::from_str(openseat_sigstore::root::PUBLIC_GOOD).unwrap();
    f(&mut v);
    TrustRoot::from_json(v.to_string().as_bytes()).unwrap()
}

/// A test Sigstore, its root, a signer and a request for a wheel.
struct Local {
    s: TestSigstore,
    root: TrustRoot,
    signer: Signer,
    sha: [u8; 32],
}

const LOCAL_WHEEL: &str = "acmeutils-1.0-py3-none-any.whl";

impl Local {
    fn new() -> Self {
        let s = TestSigstore::new();
        let root = TrustRoot::from_json(s.trusted_root_json().as_bytes()).unwrap();
        Local {
            s,
            root,
            signer: Signer::github(
                "http://127.0.0.1:1",
                "acme/acmeutils",
                "release.yml",
                "refs/heads/main",
            ),
            sha: Sha256::digest(b"wheel bytes").into(),
        }
    }

    fn req(&self) -> Sign<'_> {
        Sign {
            filename: LOCAL_WHEEL,
            sha256: self.sha,
            predicate_type: PYPI_PUBLISH_V1,
            signer: &self.signer,
            integrated_time: None,
            statement: None,
            knobs: Default::default(),
        }
    }

    fn e(&self) -> Expect<'_> {
        expect(LOCAL_WHEEL, self.sha)
    }

    /// The parts of a good attestation (leaf, statement, signature, time).
    fn parts(&self, att: &Value) -> (Vec<u8>, Vec<u8>, Vec<u8>, i64) {
        let b = |p: &[&str]| {
            STANDARD
                .decode(
                    att.pointer(&format!("/{}", p.join("/")))
                        .unwrap()
                        .as_str()
                        .unwrap(),
                )
                .unwrap()
        };
        (
            b(&["verification_material", "certificate"]),
            b(&["envelope", "statement"]),
            b(&["envelope", "signature"]),
            att["verification_material"]["transparency_entries"][0]["integratedTime"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
        )
    }

    fn logged(&self, k: LogKnobs) -> Value {
        let good = self.s.attest(&self.req());
        let (leaf, st, sig, t) = self.parts(&good);
        self.s.attestation_logged(
            &leaf,
            &st,
            &sig,
            t,
            openseat_sigstore::INTOTO_PAYLOAD_TYPE,
            &k,
        )
    }
}

#[test]
fn the_pinned_public_good_root_parses() {
    let r = public_good();
    assert!(r.authorities.len() >= 2 && !r.tlogs.is_empty() && r.ctlogs.len() >= 2);
}

#[test]
fn real_pypi_attestations_verify_offline() {
    let root = public_good();
    for name in [WHEEL, SDIST] {
        let (att, sha) = real(name);
        let v = verify(&att, &root, &expect(name, sha)).unwrap();
        assert_eq!(v.predicate_type, PYPI_PUBLISH_V1);
        assert_eq!(
            v.identity.issuer,
            "https://token.actions.githubusercontent.com"
        );
        assert_eq!(
            v.identity.source_repository_uri.as_deref(),
            Some("https://github.com/pypa/sampleproject")
        );
        assert_eq!(
            v.identity.build_signer_uri.as_deref(),
            Some(
                "https://github.com/pypa/sampleproject/.github/workflows/release.yml@refs/heads/main"
            )
        );
        // pypa/sampleproject's GitHub ids (Fulcio 1.15 and 1.17).
        assert_eq!(
            v.identity.source_repository_identifier.as_deref(),
            Some("14899596")
        );
        assert_eq!(
            v.identity.source_repository_owner_identifier.as_deref(),
            Some("647025")
        );
        // Logged on 2024-11-06, inside the ten-minute certificate.
        assert!((1_730_932_620..1_730_932_640).contains(&v.integrated_time));
        // The canonical re-serialisation of a real attestation is the
        // attestation as PyPI serves it.
        assert_eq!(v.attestation, att);
    }
}

#[test]
fn tampered_real_attestations_are_refused_with_their_reason() {
    let root = public_good();
    let (att, sha) = real(WHEEL);
    let e = expect(WHEEL, sha);
    // The file is another one, or named otherwise.
    let (_, other) = real(SDIST);
    assert_eq!(refused(&att, &root, &expect(WHEEL, other)), reason::SUBJECT);
    assert_eq!(refused(&att, &root, &expect(SDIST, sha)), reason::SUBJECT);
    // The signature, the statement or the certificate is altered.
    let sig = alter(&att, &["envelope", "signature"], |b| {
        let n = b.len() - 3;
        b[n] ^= 1;
    });
    assert_eq!(refused(&sig, &root, &e), reason::TRANSPARENCY_LOG);
    let st = alter(&att, &["envelope", "statement"], |b| {
        let s = String::from_utf8(b.clone()).unwrap();
        *b = s
            .replace(&hex::encode(sha), &hex::encode(other))
            .into_bytes();
    });
    let f = failure(&st, &root, &expect(WHEEL, other));
    assert_eq!(f.reason, reason::TRANSPARENCY_LOG);
    assert!(f.detail.contains("payload hash"), "{f}");
    let cert = alter(&att, &["verification_material", "certificate"], |b| {
        let n = b.len() / 2;
        b[n] ^= 1;
    });
    assert_eq!(refused(&cert, &root, &e), reason::TRANSPARENCY_LOG);
    // The transparency log entry's parts.
    for (p, why) in [
        (
            entry_path(&["inclusionProof", "rootHash"]),
            "inclusion proof",
        ),
        (
            entry_path(&["inclusionProof", "hashes", "0"]),
            "inclusion proof",
        ),
        (
            entry_path(&["inclusionPromise", "signedEntryTimestamp"]),
            "signed entry timestamp",
        ),
        (entry_path(&["canonicalizedBody"]), "signed entry timestamp"),
    ] {
        let a = alter(&att, &p, |b| {
            let n = b.len() / 2;
            b[n] ^= 1;
        });
        let f = failure(&a, &root, &e);
        assert_eq!(f.reason, reason::TRANSPARENCY_LOG, "{p:?}");
        assert!(f.detail.contains(why), "{p:?}: {f}");
    }
    let mut cp = att.clone();
    let env = at(
        &mut cp,
        &entry_path(&["inclusionProof", "checkpoint", "envelope"]),
    );
    *env = Value::from(env.as_str().unwrap().replace("25232885", "25232886"));
    assert_eq!(refused(&cp, &root, &e), reason::TRANSPARENCY_LOG);
    // An entry without its SET, or with its time moved: the time is the
    // log's word or nothing.
    let mut no_set = att.clone();
    at(&mut no_set, &ENTRY)
        .as_object_mut()
        .unwrap()
        .remove("inclusionPromise");
    assert_eq!(refused(&no_set, &root, &e), reason::TRANSPARENCY_LOG);
    let moved = set(
        &att,
        &entry_path(&["integratedTime"]),
        Value::from("1730932700"),
    );
    let f = failure(&moved, &root, &e);
    assert_eq!(f.reason, reason::TRANSPARENCY_LOG);
    assert!(f.detail.contains("signed entry timestamp"), "{f}");
    let v2 = set(
        &att,
        &entry_path(&["kindVersion", "version"]),
        Value::from("0.0.2"),
    );
    assert_eq!(refused(&v2, &root, &e), reason::UNSUPPORTED);
    // A predicate type the caller does not accept.
    let only_slsa = Expect {
        predicate_types: &[SLSA_PROVENANCE_V1],
        ..e.clone()
    };
    assert_eq!(refused(&att, &root, &only_slsa), reason::STATEMENT);
    // Another trust root does not trust the public-good instance.
    let other_root =
        TrustRoot::from_json(TestSigstore::new().trusted_root_json().as_bytes()).unwrap();
    assert_eq!(refused(&att, &other_root, &e), reason::TRANSPARENCY_LOG);
    // Not an attestation at all.
    assert_eq!(refused(&Value::Null, &root, &e), reason::MALFORMED);
}

/// Review F10, F11: only the fields of a version 1 attestation, at every
/// level; another version is refused.
#[test]
fn unknown_fields_and_versions_are_refused() {
    let root = public_good();
    let (att, sha) = real(WHEEL);
    let e = expect(WHEEL, sha);
    for path in [
        vec![],
        vec!["verification_material"],
        vec!["envelope"],
        entry_path(&[]),
        entry_path(&["logId"]),
        entry_path(&["kindVersion"]),
        entry_path(&["inclusionPromise"]),
        entry_path(&["inclusionProof"]),
        entry_path(&["inclusionProof", "checkpoint"]),
    ] {
        let mut a = att.clone();
        at(&mut a, &path)
            .as_object_mut()
            .unwrap()
            .insert("note".into(), json!("trust me"));
        let f = failure(&a, &root, &e);
        assert_eq!(f.reason, reason::MALFORMED, "{path:?}");
        assert!(f.detail.contains("unknown field `note`"), "{path:?}: {f}");
    }
    for v in [json!(2), json!("1"), json!(1.0), Value::Null] {
        assert_eq!(
            refused(&set(&att, &["version"], v.clone()), &root, &e),
            reason::MALFORMED,
            "{v}"
        );
    }
}

/// Review F35: one encoding per integer; a padded or signed one is
/// refused, a JSON number is taken.
#[test]
fn integers_have_one_encoding() {
    let root = public_good();
    let (att, sha) = real(WHEEL);
    let e = expect(WHEEL, sha);
    for (field, bad) in [
        (entry_path(&["integratedTime"]), "+1730932627"),
        (entry_path(&["logIndex"]), "0147137144"),
        (entry_path(&["inclusionProof", "treeSize"]), "-25232885"),
        (entry_path(&["inclusionProof", "logIndex"]), "25232882 "),
    ] {
        assert_eq!(
            refused(&set(&att, &field, Value::from(bad)), &root, &e),
            reason::MALFORMED,
            "{field:?}"
        );
    }
    let as_number = set(
        &att,
        &entry_path(&["inclusionProof", "treeSize"]),
        json!(25_232_885u64),
    );
    verify(&as_number, &root, &e).unwrap();
}

/// Review F24 (and F37): the checkpoint names the log; a checkpoint with
/// CRLF lines is not read differently from what was signed.
#[test]
fn a_checkpoint_of_another_origin_or_signer_is_refused() {
    let l = Local::new();
    let e = l.e();
    verify(&l.logged(LogKnobs::default()), &l.root, &e).unwrap();
    for k in [
        LogKnobs {
            checkpoint_origin: Some("rekor.elsewhere.test - 1".into()),
            ..Default::default()
        },
        LogKnobs {
            checkpoint_origin: Some("rekor.sigstore.test".into()),
            ..Default::default()
        },
        LogKnobs {
            checkpoint_signer: Some("rekor.elsewhere.test".into()),
            ..Default::default()
        },
    ] {
        let f = failure(&l.logged(k.clone()), &l.root, &e);
        assert_eq!(f.reason, reason::TRANSPARENCY_LOG, "{k:?}");
        assert!(f.detail.contains("checkpoint is not signed"), "{k:?}: {f}");
    }
    // The real checkpoint, its lines ended CRLF.
    let (att, sha) = real(WHEEL);
    let mut crlf = att.clone();
    let env = at(
        &mut crlf,
        &entry_path(&["inclusionProof", "checkpoint", "envelope"]),
    );
    *env = Value::from(env.as_str().unwrap().replace('\n', "\r\n"));
    assert_eq!(
        refused(&crlf, &public_good(), &expect(WHEEL, sha)),
        reason::TRANSPARENCY_LOG
    );
    // Bytes after the signature line (found by fuzzing): not signed, so
    // never stored or served.
    for tail in ["junk", "\u{2014} \n", "\n", "\u{2014} other !!!!\n"] {
        let mut a = att.clone();
        let env = at(
            &mut a,
            &entry_path(&["inclusionProof", "checkpoint", "envelope"]),
        );
        *env = Value::from(format!("{}{tail}", env.as_str().unwrap()));
        assert_eq!(
            refused(&a, &public_good(), &expect(WHEEL, sha)),
            reason::TRANSPARENCY_LOG,
            "{tail:?}"
        );
    }
}

/// G5: a checkpoint the log signed for another tree than the proof's, or
/// one signed by another key carrying the log's key hint.
#[test]
fn a_checkpoint_of_another_tree_or_key_is_refused() {
    let l = Local::new();
    let e = l.e();
    let f = failure(
        &l.logged(LogKnobs {
            checkpoint_of_other_tree: true,
            ..Default::default()
        }),
        &l.root,
        &e,
    );
    assert_eq!(f.reason, reason::TRANSPARENCY_LOG);
    assert!(f.detail.contains("not the inclusion proof's tree"), "{f}");
    let f = failure(
        &l.logged(LogKnobs {
            checkpoint_untrusted_key: true,
            ..Default::default()
        }),
        &l.root,
        &e,
    );
    assert_eq!(f.reason, reason::TRANSPARENCY_LOG);
    assert!(f.detail.contains("checkpoint is not signed"), "{f}");
}

/// Review F25: a self-consistent proof at a position past the log index
/// the SET signs.
#[test]
fn a_proof_past_the_log_index_is_refused() {
    let l = Local::new();
    let f = failure(
        &l.logged(LogKnobs {
            proof_index_past_log_index: true,
            ..Default::default()
        }),
        &l.root,
        &l.e(),
    );
    assert_eq!(f.reason, reason::TRANSPARENCY_LOG);
    assert!(f.detail.contains("past the entry's log index"), "{f}");
}

/// G3: a validly logged entry whose body names another statement, spliced
/// onto this envelope and certificate, is refused at the payload hash.
#[test]
fn a_spliced_log_entry_is_refused_at_the_payload_hash() {
    let l = Local::new();
    let f = failure(
        &l.logged(LogKnobs {
            payload_hash_of: Some(b"another statement".to_vec()),
            ..Default::default()
        }),
        &l.root,
        &l.e(),
    );
    assert_eq!(f.reason, reason::TRANSPARENCY_LOG);
    assert!(f.detail.contains("payload hash"), "{f}");
}

/// Review F15 (dismissed): the payload type is bound by the signature: an
/// entry logged for a PAE of another payload type does not verify.
#[test]
fn an_envelope_of_another_payload_type_is_refused() {
    let l = Local::new();
    let mut req = l.req();
    req.knobs.payload_type = Some("application/vnd.other+json".into());
    assert_eq!(
        refused(&l.s.attest(&req), &l.root, &l.e()),
        reason::SIGNATURE
    );
}

/// Review F26: a Rekor v2 log key (its id is not the hash of its key)
/// never vouches for a v1 entry, even under the right key id.
#[test]
fn a_v2_log_key_does_not_vouch_for_a_v1_entry() {
    let (att, sha) = real(WHEEL);
    let e = expect(WHEEL, sha);
    // The v1 log re-keyed with a non-SPKI-hash id: the entry's id matches
    // it, but the log is not a v1 log.
    let root = public_good_with(|v| {
        let id = v["tlogs"][0]["logId"]["keyId"].clone();
        v["tlogs"][0]["publicKey"]["rawBytes"] = v["ctlogs"][1]["publicKey"]["rawBytes"].clone();
        v["tlogs"][0]["logId"]["keyId"] = id;
    });
    let f = failure(&att, &root, &e);
    assert_eq!(f.reason, reason::TRANSPARENCY_LOG);
    assert!(f.detail.contains("not from a log trusted"), "{f}");
}

/// G4: a CA, Rekor log or CT log whose validFor ended before the entry was
/// integrated no longer vouches for it.
#[test]
fn keys_outside_their_validity_window_are_refused() {
    let (att, sha) = real(WHEEL);
    let e = expect(WHEEL, sha);
    let ended = Value::from("2024-01-01T00:00:00Z");
    let r = public_good_with(|v| {
        for ca in v["certificateAuthorities"].as_array_mut().unwrap() {
            ca["validFor"]["end"] = ended.clone();
        }
    });
    assert_eq!(refused(&att, &r, &e), reason::CERTIFICATE);
    let r = public_good_with(|v| v["tlogs"][0]["publicKey"]["validFor"]["end"] = ended.clone());
    assert_eq!(refused(&att, &r, &e), reason::TRANSPARENCY_LOG);
    let r = public_good_with(|v| v["ctlogs"][1]["publicKey"]["validFor"]["end"] = ended.clone());
    let f = failure(&att, &r, &e);
    assert_eq!(f.reason, reason::SCT);
    assert!(f.detail.contains("no CT log trusted"), "{f}");
}

/// G1 (and review F11, F23, F36): an attestation whose certificate
/// chains but whose SCT is missing, from an untrusted key, over another
/// TBS, of another algorithm or dated before issuance is refused `sct`,
/// with the reason.
#[test]
fn bad_scts_are_refused() {
    let l = Local::new();
    for (knob, why) in [
        (Sct::Absent, "carries no SCT"),
        (Sct::UntrustedKey, "signature does not verify"),
        (Sct::WrongTbs, "signature does not verify"),
        (Sct::WrongAlgorithm, "not its log's"),
        (Sct::Stale, "dated outside"),
    ] {
        let mut req = l.req();
        req.knobs.sct = knob;
        let f = failure(&l.s.attest(&req), &l.root, &l.e());
        assert_eq!(f.reason, reason::SCT, "{knob:?}: {f}");
        assert!(f.detail.contains(why), "{knob:?}: {f}");
    }
}

/// G2: a leaf without digital-signature key usage, or for server auth,
/// from a trusted CA, is refused `certificate`.
#[test]
fn non_code_signing_certificates_are_refused() {
    let l = Local::new();
    let mut req = l.req();
    req.knobs.digital_signature = false;
    let f = failure(&l.s.attest(&req), &l.root, &l.e());
    assert_eq!(f.reason, reason::CERTIFICATE, "{f}");
    assert!(f.detail.contains("key usage"), "{f}");
    let mut req = l.req();
    req.knobs.code_signing = false;
    let f = failure(&l.s.attest(&req), &l.root, &l.e());
    assert_eq!(f.reason, reason::CERTIFICATE, "{f}");
    assert!(f.detail.contains("chain"), "{f}");
}

/// Review F14: a CA-signed leaf naming its source repository twice is
/// refused (no first-match reading that webpki does not share).
#[test]
fn a_certificate_with_a_duplicate_extension_is_refused() {
    let l = Local::new();
    let mut req = l.req();
    req.knobs.duplicate_extension = true;
    let f = failure(&l.s.attest(&req), &l.root, &l.e());
    assert_eq!(f.reason, reason::CERTIFICATE, "{f}");
    assert!(f.detail.contains("cannot be read"), "{f}");
}

#[test]
fn the_test_sigstore_signs_what_its_root_verifies() {
    let l = Local::new();
    let e = l.e();
    let att = l.s.attest(&l.req());
    let v = verify(&att, &l.root, &e).unwrap();
    assert_eq!(v.identity.issuer, "http://127.0.0.1:1");
    assert_eq!(
        v.identity.build_signer_uri.as_deref(),
        Some("https://github.com/acme/acmeutils/.github/workflows/release.yml@refs/heads/main")
    );
    assert_eq!(v.attestation, att);
    // The public-good root does not trust the test instance.
    assert_eq!(refused(&att, &public_good(), &e), reason::TRANSPARENCY_LOG);
    // Logged after the certificate expired.
    let (leaf, st, sig, now) = l.parts(&att);
    let late = l.s.attestation(&leaf, &st, &sig, now + 3600);
    assert_eq!(refused(&late, &l.root, &e), reason::CERTIFICATE);
    // Two subjects, or a statement that is not in-toto v1.
    let subject = json!({ "name": LOCAL_WHEEL, "digest": { "sha256": hex::encode(l.sha) } });
    for (st, why) in [
        (
            json!({ "_type": openseat_sigstore::INTOTO_STATEMENT_V1, "subject": [subject, subject],
                    "predicateType": PYPI_PUBLISH_V1, "predicate": null }),
            reason::STATEMENT,
        ),
        (
            json!({ "_type": "https://in-toto.io/Statement/v0.1", "subject": [subject],
                    "predicateType": PYPI_PUBLISH_V1, "predicate": null }),
            reason::STATEMENT,
        ),
    ] {
        let a = l.s.attest(&Sign {
            statement: Some(st),
            ..l.req()
        });
        assert_eq!(refused(&a, &l.root, &e), why);
    }
}

/// G6: the test Sigstore's log entries are faithful where the verifier
/// does not look: `envelopeHash` is the hash of the envelope as
/// sigstore-python submits it (as Rekor logged it for the real fixtures),
/// and the CA chain has an intermediate.
#[test]
fn the_test_sigstore_is_faithful_to_rekor_and_fulcio() {
    use openseat_sigstore::testsigner::envelope_json;
    let body_of = |att: &Value| -> Value {
        serde_json::from_slice(
            &STANDARD
                .decode(
                    att["verification_material"]["transparency_entries"][0]["canonicalizedBody"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap()
    };
    let env_hash = |att: &Value| {
        let d = |k: &str| {
            STANDARD
                .decode(att["envelope"][k].as_str().unwrap())
                .unwrap()
        };
        hex::encode(Sha256::digest(envelope_json(
            openseat_sigstore::INTOTO_PAYLOAD_TYPE,
            &d("statement"),
            &d("signature"),
        )))
    };
    for name in [WHEEL, SDIST] {
        let (att, _) = real(name);
        assert_eq!(
            body_of(&att)["spec"]["envelopeHash"]["value"],
            env_hash(&att)
        );
    }
    let l = Local::new();
    let att = l.s.attest(&l.req());
    assert_eq!(
        body_of(&att)["spec"]["envelopeHash"]["value"],
        env_hash(&att)
    );
    assert_eq!(l.root.authorities[0].chain.len(), 2);
}

/// E08 story 8.2: npm provenance is a Sigstore bundle about a package
/// URL and the tarball's sha512. The real `@sigstore/core` 4.0.2 bundle
/// (npmjs' attestations endpoint) and tarball verify through the one
/// verifier, offline; the rebuilt bundle reads back to the verified
/// attestation; another digest or name is refused.
#[test]
fn real_npm_provenance_verifies_as_a_bundle() {
    use openseat_sigstore::SubjectDigest;
    use openseat_sigstore::bundle::{to_attestation, to_bundle};
    use sha2::Sha512;
    let bundle: Value = serde_json::from_slice(&data("sigstore-core-4.0.2.sigstore")).unwrap();
    let tgz = data("sigstore-core-4.0.2.tgz");
    let sha512: [u8; 64] = Sha512::digest(&tgz).into();
    let purl = "pkg:npm/%40sigstore/core@4.0.2";
    let e = Expect {
        filename: purl,
        digest: SubjectDigest::Sha512(sha512),
        predicate_types: &[SLSA_PROVENANCE_V1],
    };
    let att = to_attestation(&bundle).unwrap();
    let v = verify(&att, &public_good(), &e).unwrap();
    assert_eq!(v.predicate_type, SLSA_PROVENANCE_V1);
    assert_eq!(
        v.identity.source_repository_uri.as_deref(),
        Some("https://github.com/sigstore/sigstore-js")
    );
    let rebuilt = to_bundle(&v.attestation);
    assert_eq!(to_attestation(&rebuilt).unwrap(), v.attestation);
    assert!(verify(&to_attestation(&rebuilt).unwrap(), &public_good(), &e).is_ok());
    // The same bundle about another tarball, or another name.
    let mut other = sha512;
    other[0] ^= 1;
    let bad = Expect {
        digest: SubjectDigest::Sha512(other),
        ..e.clone()
    };
    assert_eq!(refused(&att, &public_good(), &bad), reason::SUBJECT);
    let bad = Expect {
        filename: "pkg:npm/%40sigstore/core@4.0.3",
        ..e.clone()
    };
    assert_eq!(refused(&att, &public_good(), &bad), reason::SUBJECT);
    // Code review 8.2 F121: the refusal names the subject asked
    // for, not a "file" an npm publisher never named.
    let f = failure(&att, &public_good(), &bad);
    assert!(
        f.detail.contains("pkg:npm/%40sigstore/core@4.0.3"),
        "{}",
        f.detail
    );
    assert!(!f.detail.contains("file"), "{}", f.detail);
    // A sha256 subject check of an npm statement finds none.
    let bad = Expect {
        digest: SubjectDigest::Sha256(Sha256::digest(&tgz).into()),
        ..e.clone()
    };
    assert_eq!(refused(&att, &public_good(), &bad), reason::SUBJECT);
    // A tampered signature is refused through the bundle as well.
    let mut b = bundle.clone();
    b["dsseEnvelope"]["signatures"][0]["sig"] = json!(STANDARD.encode([0u8; 70]));
    let r = verify(&to_attestation(&b).unwrap(), &public_good(), &e)
        .unwrap_err()
        .reason;
    assert!(
        r == reason::TRANSPARENCY_LOG || r == reason::SIGNATURE,
        "{r}"
    );
}
