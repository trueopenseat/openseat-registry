//! Story 7.2: PEP 740 attestations verify offline, and every tampered part
//! is refused with its reason. The real fixtures are `sampleproject` 4.0.0
//! as PyPI serves it (files.pythonhosted.org, and its Integrity API
//! provenance), signed by Sigstore's public-good instance from
//! `pypa/sampleproject`'s release workflow; they verify against the pinned
//! public-good trust root with no network.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use openseat_sigstore::testsigner::{Sign, Signer, TestSigstore};
use openseat_sigstore::{Expect, PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1, TrustRoot, reason, verify};
use serde_json::Value;
use sha2::{Digest, Sha256};

const PREDICATES: &[&str] = &[PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1];
const WHEEL: &str = "sampleproject-4.0.0-py3-none-any.whl";
const SDIST: &str = "sampleproject-4.0.0.tar.gz";

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn real(name: &str) -> (Value, [u8; 32]) {
    let prov: Value = serde_json::from_slice(&data(&format!("{name}.provenance"))).unwrap();
    let att = prov["attestation_bundles"][0]["attestations"][0].clone();
    (att, Sha256::digest(data(name)).into())
}

fn expect(filename: &str, sha256: [u8; 32]) -> Expect<'_> {
    Expect {
        filename,
        sha256,
        predicate_types: PREDICATES,
    }
}

fn refused(att: &Value, root: &TrustRoot, e: &Expect<'_>) -> &'static str {
    verify(att, root, e).expect_err("refused").reason
}

/// Rewrites a base64 field of the attestation with `f`.
fn alter(att: &Value, path: &[&str], f: impl Fn(&mut Vec<u8>)) -> Value {
    let mut a = att.clone();
    let mut v = &mut a;
    for p in path {
        v = match p.parse::<usize>() {
            Ok(i) => &mut v[i],
            Err(_) => &mut v[*p],
        };
    }
    let mut bytes = STANDARD.decode(v.as_str().unwrap()).unwrap();
    f(&mut bytes);
    *v = Value::from(STANDARD.encode(bytes));
    a
}

#[test]
fn the_pinned_public_good_root_parses() {
    let r = TrustRoot::public_good();
    assert!(r.authorities.len() >= 2 && !r.tlogs.is_empty() && r.ctlogs.len() >= 2);
}

#[test]
fn real_pypi_attestations_verify_offline() {
    let root = TrustRoot::public_good();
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
        // Logged on 2024-11-06, inside the ten-minute certificate.
        assert!((1_730_932_620..1_730_932_640).contains(&v.integrated_time));
    }
}

#[test]
fn tampered_real_attestations_are_refused_with_their_reason() {
    let root = TrustRoot::public_good();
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
    assert_eq!(refused(&sig, &root, &e), reason::SIGNATURE);
    let st = alter(&att, &["envelope", "statement"], |b| {
        let s = String::from_utf8(b.clone()).unwrap();
        *b = s
            .replace(&hex::encode(sha), &hex::encode(other))
            .into_bytes();
    });
    assert_eq!(
        refused(&st, &root, &expect(WHEEL, other)),
        reason::SIGNATURE
    );
    let cert = alter(&att, &["verification_material", "certificate"], |b| {
        let n = b.len() / 2;
        b[n] ^= 1;
    });
    assert_eq!(refused(&cert, &root, &e), reason::CERTIFICATE);
    // The transparency log entry's parts.
    let entry = ["verification_material", "transparency_entries", "0"];
    let path = |rest: &[&'static str]| -> Vec<&'static str> {
        entry.iter().copied().chain(rest.iter().copied()).collect()
    };
    for p in [
        path(&["inclusionProof", "rootHash"]),
        path(&["inclusionProof", "hashes", "0"]),
        path(&["inclusionPromise", "signedEntryTimestamp"]),
        path(&["canonicalizedBody"]),
    ] {
        let a = alter(&att, &p, |b| {
            let n = b.len() / 2;
            b[n] ^= 1;
        });
        assert_eq!(refused(&a, &root, &e), reason::TRANSPARENCY_LOG, "{p:?}");
    }
    let mut cp = att.clone();
    let env = cp["verification_material"]["transparency_entries"][0]["inclusionProof"]
        ["checkpoint"]["envelope"]
        .as_str()
        .unwrap()
        .replace("25232885", "25232886");
    cp["verification_material"]["transparency_entries"][0]["inclusionProof"]["checkpoint"]["envelope"] =
        Value::from(env);
    assert_eq!(refused(&cp, &root, &e), reason::TRANSPARENCY_LOG);
    // An entry without its SET, or with its time moved: the time is the
    // log's word or nothing.
    let mut no_set = att.clone();
    no_set["verification_material"]["transparency_entries"][0]
        .as_object_mut()
        .unwrap()
        .remove("inclusionPromise");
    assert_eq!(refused(&no_set, &root, &e), reason::TRANSPARENCY_LOG);
    let mut moved = att.clone();
    moved["verification_material"]["transparency_entries"][0]["integratedTime"] =
        Value::from("1730932700");
    assert_eq!(refused(&moved, &root, &e), reason::TRANSPARENCY_LOG);
    let mut v2 = att.clone();
    v2["verification_material"]["transparency_entries"][0]["kindVersion"]["version"] =
        Value::from("0.0.2");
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
    assert_eq!(refused(&att, &other_root, &e), reason::CERTIFICATE);
    // Not an attestation at all.
    assert_eq!(refused(&Value::Null, &root, &e), reason::MALFORMED);
}

#[test]
fn the_test_sigstore_signs_what_its_root_verifies() {
    let s = TestSigstore::new();
    let root = TrustRoot::from_json(s.trusted_root_json().as_bytes()).unwrap();
    let signer = Signer::github(
        "http://127.0.0.1:1",
        "acme/acmeutils",
        "release.yml",
        "refs/heads/main",
    );
    let sha: [u8; 32] = Sha256::digest(b"wheel bytes").into();
    let req = Sign {
        filename: "acmeutils-1.0-py3-none-any.whl",
        sha256: sha,
        predicate_type: PYPI_PUBLISH_V1,
        signer: &signer,
        integrated_time: None,
        statement: None,
    };
    let att = s.attest(&req);
    let e = expect(req.filename, sha);
    let v = verify(&att, &root, &e).unwrap();
    assert_eq!(v.identity.issuer, "http://127.0.0.1:1");
    assert_eq!(
        v.identity.build_signer_uri.as_deref(),
        Some("https://github.com/acme/acmeutils/.github/workflows/release.yml@refs/heads/main")
    );
    // The public-good root does not trust the test instance.
    assert_eq!(
        refused(&att, &TrustRoot::public_good(), &e),
        reason::CERTIFICATE
    );
    // Logged after the certificate expired.
    let b = |f: &str| STANDARD.decode(att["verification_material"][f].as_str().unwrap_or_default());
    let leaf = b("certificate").unwrap();
    let st = STANDARD
        .decode(att["envelope"]["statement"].as_str().unwrap())
        .unwrap();
    let sig = STANDARD
        .decode(att["envelope"]["signature"].as_str().unwrap())
        .unwrap();
    let now: i64 = att["verification_material"]["transparency_entries"][0]["integratedTime"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let late = s.attestation(&leaf, &st, &sig, now + 3600);
    assert_eq!(refused(&late, &root, &e), reason::CERTIFICATE);
    // Two subjects, or a statement that is not in-toto v1.
    let subject =
        serde_json::json!({ "name": req.filename, "digest": { "sha256": hex::encode(sha) } });
    for (st, why) in [
        (
            serde_json::json!({ "_type": openseat_sigstore::INTOTO_STATEMENT_V1, "subject": [subject, subject],
                                "predicateType": PYPI_PUBLISH_V1, "predicate": null }),
            reason::STATEMENT,
        ),
        (
            serde_json::json!({ "_type": "https://in-toto.io/Statement/v0.1", "subject": [subject],
                                "predicateType": PYPI_PUBLISH_V1, "predicate": null }),
            reason::STATEMENT,
        ),
    ] {
        let a = s.attest(&Sign {
            statement: Some(st),
            ..req.clone()
        });
        assert_eq!(refused(&a, &root, &e), why);
    }
}
