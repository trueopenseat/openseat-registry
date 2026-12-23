//! Story 7.2 code review G12: a project page whose files have no
//! attestation is byte for byte the page story 7.1 rendered (so its ETag
//! is too); the `provenance` key and `data-provenance` attribute appear
//! only on attested files. The digests below are of the pages 7.1's
//! renderer (commit 2a911bd) produced for these files.

use registry_eco_pypi::render::package;
use registry_repo::types::{MemberFileView, RenderCtx};
use registry_types::Digest;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn file(version: &str, filename: &str, yanked: Option<&str>) -> MemberFileView {
    MemberFileView {
        version: version.into(),
        filename: filename.into(),
        digest: Some(Digest::from_bytes([1; 32])),
        size: 42,
        yanked: yanked.is_some(),
        facts: json!({
            "extra": { "requires_python": ">=3.8" },
            "sidecars": { ".metadata": { "digest": format!("sha256:{}", "ab".repeat(32)) } },
        }),
        uploaded_at: Some(1_764_720_000_123),
        yank_reason: yanked.map(str::to_owned),
        yanked_at: None,
        provenance: false,
        tags: Vec::new(),
        deprecated: None,
    }
}

fn files() -> Vec<MemberFileView> {
    vec![
        file(
            "1.0",
            "acme_utils-1.0-py3-none-any.whl",
            Some("broken <build>"),
        ),
        file("1.0", "acme_utils-1.0.tar.gz", None),
    ]
}

fn ctx() -> RenderCtx {
    RenderCtx {
        base_path: "/default/py".into(),
        public_url: "http://r".into(),
        repo_id: String::new(),
        params: Default::default(),
        upstream_index: None,
    }
}

#[test]
fn pages_without_attestations_are_story_7_1_pages() {
    let docs = package(&ctx(), "acme-utils", &files());
    let digests: Vec<String> = docs
        .iter()
        .map(|d| format!("{} {}", d.variant, hex::encode(Sha256::digest(&d.bytes))))
        .collect();
    assert_eq!(
        digests,
        GOLDEN,
        "{:#?}",
        docs.iter()
            .map(|d| String::from_utf8_lossy(&d.bytes))
            .collect::<Vec<_>>()
    );
}

#[test]
fn only_attested_files_gain_the_provenance_key() {
    let mut f = files();
    f[1].provenance = true;
    let docs = package(&ctx(), "acme-utils", &f);
    let j: Value = serde_json::from_slice(&docs[0].bytes).unwrap();
    assert!(j["files"][0].get("provenance").is_none());
    assert_eq!(
        j["files"][1]["provenance"],
        "/default/py/integrity/acme-utils/1.0/acme_utils-1.0.tar.gz/provenance"
    );
    let plain: Value =
        serde_json::from_slice(&package(&ctx(), "acme-utils", &files())[0].bytes).unwrap();
    let mut without = j.clone();
    without["files"][1]
        .as_object_mut()
        .unwrap()
        .remove("provenance");
    assert_eq!(without, plain, "the key is the only difference");
    let h = String::from_utf8(docs[1].bytes.clone()).unwrap();
    assert_eq!(h.matches("data-provenance=").count(), 1, "{h}");
}

const GOLDEN: [&str; 2] = [
    "json c28b092afb7f5bf448791f53895c562cd93f59722ce99da820886d6d936e9500",
    "html dadfe2e560806a61c8a439dc1d6d51cc396e3cc6e3858ae3bcc660458d0711af",
];
