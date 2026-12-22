//! `verify` never panics and never accepts what it should not: any JSON,
//! and the real `sampleproject` 4.0.0 attestation with bytes of any of its
//! fields rewritten by the fuzzer, against the pinned public-good root. A
//! mutant that verifies must be one the canonical form round-trips.
#![no_main]
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use libfuzzer_sys::fuzz_target;
use openseat_sigstore::{Expect, PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1, TrustRoot, verify};
use serde_json::Value;
use std::sync::OnceLock;

const WHEEL: &str = "sampleproject-4.0.0-py3-none-any.whl";
const PROVENANCE: &[u8] =
    include_bytes!("../../tests/data/sampleproject-4.0.0-py3-none-any.whl.provenance");
const SHA256: &str = "dee3eb5e5d0e74e1ae1c3bf5fe8aaa5d2e5b7d5ea0e5bb3c6c1a0f7d1a2b3c4d";

struct Fixture {
    root: TrustRoot,
    att: Value,
    sha: [u8; 32],
    paths: Vec<Vec<String>>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let prov: Value = serde_json::from_slice(PROVENANCE).unwrap();
        let att = prov["attestation_bundles"][0]["attestations"][0].clone();
        // The subject's digest, as the statement names it.
        let st: Value = serde_json::from_slice(
            &STANDARD
                .decode(att["envelope"]["statement"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let hex = st["subject"][0]["digest"]["sha256"]
            .as_str()
            .unwrap_or(SHA256);
        let mut sha = [0u8; 32];
        for (i, b) in sha.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        let mut paths = Vec::new();
        strings(&att, &mut Vec::new(), &mut paths);
        Fixture {
            root: TrustRoot::public_good().unwrap(),
            att,
            sha,
            paths,
        }
    })
}

/// The paths of every string leaf of `v`.
fn strings(v: &Value, at: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match v {
        Value::String(_) => out.push(at.clone()),
        Value::Object(m) => {
            for (k, x) in m {
                at.push(k.clone());
                strings(x, at, out);
                at.pop();
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                at.push(i.to_string());
                strings(x, at, out);
                at.pop();
            }
        }
        _ => {}
    }
}

fn leaf<'v>(v: &'v mut Value, path: &[String]) -> &'v mut Value {
    path.iter().fold(v, |v, p| match p.parse::<usize>() {
        Ok(i) => &mut v[i],
        Err(_) => &mut v[p.as_str()],
    })
}

fuzz_target!(|data: &[u8]| {
    let f = fixture();
    let expect = Expect {
        filename: WHEEL,
        digest: openseat_sigstore::SubjectDigest::Sha256(f.sha),
        predicate_types: &[PYPI_PUBLISH_V1, SLSA_PROVENANCE_V1],
    };
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let att = if mode % 2 == 0 {
        match serde_json::from_slice::<Value>(rest) {
            Ok(v) => v,
            Err(_) => return,
        }
    } else {
        // Rewrite one field: its decoded bytes (base64 fields) or its text
        // at a position the input chooses, with the input's bytes.
        let Some((&which, rest)) = rest.split_first() else {
            return;
        };
        let Some((&at, patch)) = rest.split_first() else {
            return;
        };
        let mut a = f.att.clone();
        let path = &f.paths[usize::from(which) % f.paths.len()];
        let v = leaf(&mut a, path);
        let text = v.as_str().unwrap_or_default().to_owned();
        *v = Value::from(match STANDARD.decode(&text) {
            Ok(mut b) if !b.is_empty() => {
                let i = usize::from(at) % b.len();
                let end = (i + patch.len()).min(b.len());
                b[i..end].copy_from_slice(&patch[..end - i]);
                STANDARD.encode(b)
            }
            _ => {
                let mut t = text.into_bytes();
                let i = usize::from(at) % (t.len() + 1);
                t.splice(i..i, patch.iter().copied());
                String::from_utf8_lossy(&t).into_owned()
            }
        });
        a
    };
    if let Ok(v) = verify(&att, &f.root, &expect) {
        // Only the real attestation (or an equal re-encoding) verifies:
        // what verified is what is served.
        assert_eq!(v.attestation, f.att, "a mutant verified");
    }
});
