//! ADR-006 (story 7.2, decision D1): `openseat-sigstore`'s own X.509
//! reader (`der.rs`, `cert.rs`) agrees with an independent one,
//! `x509-parser`, on every certificate it accepts: real ones (the
//! `sampleproject` leaves, the public-good CA chain), the test Sigstore's
//! (every knob), and thousands of mutants of them (each byte flipped,
//! truncations, insertions). Ours may refuse more (it is strict DER); it
//! never accepts a certificate the other refuses, and never reads one
//! otherwise: issuer, subject, validity, key, extensions (OID, critical,
//! value, order).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use openseat_sigstore::cert::Cert;
use openseat_sigstore::testsigner::{Knobs, Sct, Sign, Signer, TestSigstore};
use serde_json::Value;
use x509_parser::prelude::*;

fn data(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The certificates of an attestation and of a trust root.
fn corpus() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for name in [
        "sampleproject-4.0.0-py3-none-any.whl",
        "sampleproject-4.0.0.tar.gz",
    ] {
        let prov: Value = serde_json::from_slice(&data(&format!("{name}.provenance"))).unwrap();
        let att = &prov["attestation_bundles"][0]["attestations"][0];
        out.push(
            STANDARD
                .decode(
                    att["verification_material"]["certificate"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
        );
    }
    let root = openseat_sigstore::TrustRoot::public_good().unwrap();
    for ca in &root.authorities {
        out.extend(ca.chain.iter().cloned());
    }
    let s = TestSigstore::new();
    let signer = Signer::github(
        "https://issuer.test",
        "acme/acmeutils",
        "release.yml",
        "refs/heads/main",
    );
    let gitlab = Signer::gitlab("https://gitlab.com", "acme/tools", ".gitlab-ci.yml", "main");
    for (who, knobs) in [
        (&signer, Knobs::default()),
        (&gitlab, Knobs::default()),
        (
            &signer,
            Knobs {
                sct: Sct::Absent,
                ..Knobs::default()
            },
        ),
        (
            &signer,
            Knobs {
                digital_signature: false,
                code_signing: false,
                ..Knobs::default()
            },
        ),
        (
            &signer,
            Knobs {
                duplicate_extension: true,
                ..Knobs::default()
            },
        ),
    ] {
        let att = s.attest(&Sign {
            filename: "a-1.0-py3-none-any.whl",
            sha256: [7; 32],
            predicate_type: openseat_sigstore::PYPI_PUBLISH_V1,
            signer: who,
            integrated_time: None,
            statement: None,
            knobs,
        });
        out.push(
            STANDARD
                .decode(
                    att["verification_material"]["certificate"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
        );
    }
    let test_root =
        openseat_sigstore::TrustRoot::from_json(s.trusted_root_json().as_bytes()).unwrap();
    out.extend(test_root.authorities[0].chain.iter().cloned());
    out
}

/// Every mutant of `der` this test reads: each byte flipped (two ways),
/// every truncation at 1/16 steps, a byte inserted at 1/16 steps.
fn mutants(der: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![der.to_vec()];
    for i in 0..der.len() {
        for x in [0x01u8, 0x80] {
            let mut m = der.to_vec();
            m[i] ^= x;
            out.push(m);
        }
    }
    let step = (der.len() / 16).max(1);
    for i in (0..der.len()).step_by(step) {
        out.push(der[..i].to_vec());
        let mut m = der.to_vec();
        m.insert(i, 0);
        out.push(m);
    }
    out
}

/// `None` when they agree, else what differs.
fn disagreement(der: &[u8]) -> Option<String> {
    let ours = Cert::parse(der)?;
    let theirs = match X509Certificate::from_der(der) {
        Ok(([], c)) => c,
        Ok(_) => return Some("x509-parser leaves trailing bytes".into()),
        Err(e) => return Some(format!("x509-parser refuses it: {e}")),
    };
    let tbs = &theirs.tbs_certificate;
    if ours.tbs.raw != tbs.as_ref() {
        return Some("the TBSCertificate differs".into());
    }
    if ours.issuer != tbs.issuer.as_raw() || ours.subject != tbs.subject.as_raw() {
        return Some("the issuer or subject differs".into());
    }
    if ours.not_before != tbs.validity.not_before.timestamp()
        || ours.not_after != tbs.validity.not_after.timestamp()
    {
        return Some(format!(
            "the validity differs: ours {}..{}, theirs {}..{}",
            ours.not_before,
            ours.not_after,
            tbs.validity.not_before.timestamp(),
            tbs.validity.not_after.timestamp()
        ));
    }
    if ours.spki != tbs.subject_pki.raw {
        return Some("the SubjectPublicKeyInfo differs".into());
    }
    let exts = tbs.extensions();
    if exts.len() != ours.extensions.len() {
        return Some(format!(
            "{} extensions here, {} there",
            ours.extensions.len(),
            exts.len()
        ));
    }
    for (a, b) in ours.extensions.iter().zip(exts) {
        if a.oid != b.oid.as_bytes() || a.critical != b.critical || a.value != b.value {
            return Some(format!("the extension {} differs", b.oid));
        }
    }
    // x509-parser's own duplicate check: ours refuses duplicates.
    if tbs.extensions_map().is_err() {
        return Some("x509-parser finds a duplicate extension".into());
    }
    None
}

#[test]
fn our_reader_agrees_with_x509_parser_on_every_certificate_it_accepts() {
    let mut read = 0usize;
    let mut accepted = 0usize;
    for cert in corpus() {
        for m in mutants(&cert) {
            read += 1;
            if Cert::parse(&m).is_some() {
                accepted += 1;
            }
            if let Some(d) = disagreement(&m) {
                let at = cert.iter().zip(&m).position(|(a, b)| a != b);
                let around = at.map(|i| {
                    let lo = i.saturating_sub(6);
                    (
                        hex::encode(&cert[lo..(i + 6).min(cert.len())]),
                        hex::encode(&m[lo..(i + 6).min(m.len())]),
                    )
                });
                panic!(
                    "{d}: mutant of {} bytes differing at {at:?} {around:?}",
                    m.len()
                );
            }
        }
    }
    // The real and test certificates themselves are accepted (all but the
    // duplicate-extension one), and many mutants are read.
    assert!(read > 10_000, "{read}");
    assert!(accepted >= 11, "{accepted}");
}
