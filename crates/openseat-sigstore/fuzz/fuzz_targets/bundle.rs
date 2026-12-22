//! Code review 8.2 F103 (ADR-006): the Sigstore bundle adapter
//! (`bundle::to_attestation`, `bundle::to_bundle`) and `verify` with an
//! npm subject (`SubjectDigest::Sha512`) never panic and never accept what
//! they should not: any JSON; the real `@sigstore/core` 4.0.2 provenance
//! bundle with bytes of any of its text fields rewritten; and the same
//! bundle under a structural edit (a key removed, a node replaced, an
//! array entry doubled, another media type, the certificate as a chain).
//! A mutant that verifies must rebuild to the canonical bundle, and the
//! rebuilt bundle must read back as what verified.
#![no_main]
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use libfuzzer_sys::fuzz_target;
use openseat_sigstore::bundle::{to_attestation, to_bundle};
use openseat_sigstore::{Expect, SLSA_PROVENANCE_V1, SubjectDigest, TrustRoot, verify};
use serde_json::{Value, json};
use std::sync::OnceLock;

const PURL: &str = "pkg:npm/%40sigstore/core@4.0.2";
const BUNDLE: &[u8] = include_bytes!("../../tests/data/sigstore-core-4.0.2.sigstore");

struct Fixture {
    root: TrustRoot,
    bundle: Value,
    sha512: [u8; 64],
    canonical: Value,
    /// Every text leaf, and every node, of the bundle.
    texts: Vec<Vec<String>>,
    nodes: Vec<Vec<String>>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let bundle: Value = serde_json::from_slice(BUNDLE).unwrap();
        // The subject's digest, as the signed statement names it.
        let st: Value = serde_json::from_slice(
            &STANDARD
                .decode(bundle["dsseEnvelope"]["payload"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let hex = st["subject"][0]["digest"]["sha512"].as_str().unwrap();
        let mut sha512 = [0u8; 64];
        for (i, b) in sha512.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        let root = TrustRoot::public_good().unwrap();
        let att = to_attestation(&bundle).unwrap();
        let v = verify(&att, &root, &expect(sha512)).unwrap();
        let canonical = to_bundle(&v.attestation);
        let (mut texts, mut nodes) = (Vec::new(), Vec::new());
        walk(&bundle, &mut Vec::new(), &mut texts, &mut nodes);
        Fixture {
            root,
            bundle,
            sha512,
            canonical,
            texts,
            nodes,
        }
    })
}

fn expect(sha512: [u8; 64]) -> Expect<'static> {
    Expect {
        filename: PURL,
        digest: SubjectDigest::Sha512(sha512),
        predicate_types: &[SLSA_PROVENANCE_V1],
    }
}

fn walk(
    v: &Value,
    at: &mut Vec<String>,
    texts: &mut Vec<Vec<String>>,
    nodes: &mut Vec<Vec<String>>,
) {
    nodes.push(at.clone());
    match v {
        Value::String(_) => texts.push(at.clone()),
        Value::Object(m) => {
            for (k, x) in m {
                at.push(k.clone());
                walk(x, at, texts, nodes);
                at.pop();
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                at.push(i.to_string());
                walk(x, at, texts, nodes);
                at.pop();
            }
        }
        _ => {}
    }
}

fn node<'v>(v: &'v mut Value, path: &[String]) -> &'v mut Value {
    path.iter().fold(v, |v, p| match p.parse::<usize>() {
        Ok(i) => &mut v[i],
        Err(_) => &mut v[p.as_str()],
    })
}

const MEDIA: &[&str] = &[
    "application/vnd.dev.sigstore.bundle+json;version=0.1",
    "application/vnd.dev.sigstore.bundle+json;version=0.2",
    "application/vnd.dev.sigstore.bundle+json;version=0.3",
    "application/vnd.dev.sigstore.bundle.v0.3+json",
    "application/vnd.dev.sigstore.bundle.v0.4+json",
];

/// A structural edit of the real bundle chosen by `op`, `at` and `what`.
fn edit(f: &Fixture, op: u8, at: u8, what: u8) -> Value {
    let mut b = f.bundle.clone();
    let path = &f.nodes[usize::from(at) % f.nodes.len()];
    let odd = [
        json!(null),
        json!(0),
        json!(-1),
        json!(""),
        json!("x"),
        json!([]),
        json!({}),
        json!(true),
        json!([null]),
        json!(u64::MAX),
    ];
    match op % 5 {
        // Remove the node from its parent.
        0 => {
            if let Some((last, parent)) = path.split_last() {
                match node(&mut b, parent) {
                    Value::Object(m) => {
                        m.remove(last);
                    }
                    Value::Array(a) => {
                        if let Ok(i) = last.parse::<usize>()
                            && i < a.len()
                        {
                            a.remove(i);
                        }
                    }
                    _ => {}
                }
            }
        }
        // Replace it with an odd value.
        1 => *node(&mut b, path) = odd[usize::from(what) % odd.len()].clone(),
        // Double an array's first entry.
        2 => {
            if let Value::Array(a) = node(&mut b, path)
                && let Some(x) = a.first().cloned()
            {
                a.push(x);
            }
        }
        // Another media type.
        3 => b["mediaType"] = json!(MEDIA[usize::from(what) % MEDIA.len()]),
        // The certificate as a chain, with an entry the input picks after it.
        _ => {
            let vm = b["verificationMaterial"].as_object_mut().unwrap();
            let leaf = vm.remove("certificate").unwrap_or(Value::Null);
            let mut certs = vec![leaf];
            if what % 2 == 1 {
                certs.push(odd[usize::from(at) % odd.len()].clone());
            }
            vm.insert(
                "x509CertificateChain".into(),
                json!({ "certificates": certs }),
            );
        }
    }
    b
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let b = match mode % 3 {
        0 => match serde_json::from_slice::<Value>(rest) {
            Ok(v) => v,
            Err(_) => return,
        },
        1 => {
            // Rewrite one text field: its decoded bytes (base64 fields) or
            // its text, at a position the input chooses.
            let [which, at, patch @ ..] = rest else {
                return;
            };
            let mut b = f.bundle.clone();
            let v = node(&mut b, &f.texts[usize::from(*which) % f.texts.len()]);
            let text = v.as_str().unwrap_or_default().to_owned();
            *v = Value::from(match STANDARD.decode(&text) {
                Ok(mut bytes) if !bytes.is_empty() => {
                    let i = usize::from(*at) % bytes.len();
                    let end = (i + patch.len()).min(bytes.len());
                    bytes[i..end].copy_from_slice(&patch[..end - i]);
                    STANDARD.encode(bytes)
                }
                _ => {
                    let mut t = text.into_bytes();
                    let i = usize::from(*at) % (t.len() + 1);
                    t.splice(i..i, patch.iter().copied());
                    String::from_utf8_lossy(&t).into_owned()
                }
            });
            b
        }
        _ => {
            let [op, at, what, ..] = rest else {
                return;
            };
            edit(f, *op, *at, *what)
        }
    };
    let _ = to_bundle(&b);
    let Ok(att) = to_attestation(&b) else {
        return;
    };
    if let Ok(v) = verify(&att, &f.root, &expect(f.sha512)) {
        let out = to_bundle(&v.attestation);
        assert_eq!(out, f.canonical, "a bundle mutant verified");
        assert_eq!(
            to_attestation(&out).unwrap(),
            v.attestation,
            "the rebuilt bundle reads back"
        );
    }
});
