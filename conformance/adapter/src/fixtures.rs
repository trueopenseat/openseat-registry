//! Fixture artifacts and data (scanner-adapter.yaml `conformance_kit`
//! `fixtures`): stub archives with a known expected verdict, a second
//! repository type (`kitx`, the Starlark stub under another media type
//! and purl type) that no reference adapter understands, and a fixture
//! OSV/malicious-packages database. Nothing here reaches a network.

use serde_json::json;
use std::path::Path;

/// The stub repository type's media type.
pub const STUB_MEDIA_TYPE: &str = "application/vnd.openseat.stub.archive";

/// The `kitx` fixture type's media type: covered by the adapter under
/// test's registration, understood by none (the `unsupported` scenario).
pub const KITX_MEDIA_TYPE: &str = "application/vnd.openseat.kitx.archive";

/// The OSV ecosystem the fixture database files stub packages under; an
/// adapter maps purl type `generic` (the stub type's) to it.
pub const STUB_ECOSYSTEM: &str = "OpenSeat-Stub";

/// The package the fixture database lists as malicious, and whose stub
/// archive declares itself malicious.
pub const MALICIOUS_PACKAGE: &str = "kit-evil";

/// A `.tar.gz` of entries.
pub fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut b = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    ));
    for (path, data) in entries {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(0);
        h.set_cksum();
        b.append_data(&mut h, path, *data).expect("in-memory tar");
    }
    b.into_inner()
        .and_then(|gz| gz.finish())
        .expect("in-memory gzip")
}

/// A stub archive (`STUB.toml` with name, version and `verdict`), read
/// the same by the native stub type, the Starlark stub and `kitx`.
pub fn stub_archive(name: &str, version: &str, verdict: &str) -> Vec<u8> {
    let toml = format!("name = \"{name}\"\nversion = \"{version}\"\nverdict = \"{verdict}\"\n");
    tar_gz(&[
        ("STUB.toml", toml.as_bytes()),
        ("README", b"a conformance kit fixture\n"),
    ])
}

/// The `kitx` repository type: the Starlark stub (conformance/extension-kit)
/// renamed, with its own media type and purl type.
pub fn kitx_star() -> String {
    include_str!("../../extension-kit/stub/stub.star")
        .replace(
            "MEDIA_TYPE = \"application/vnd.openseat.stub.archive\"",
            &format!("MEDIA_TYPE = \"{KITX_MEDIA_TYPE}\""),
        )
        .replace("name = \"stubstar\"", "name = \"kitx\"")
        .replace("purl_type = \"generic\"", "purl_type = \"kitx\"")
        .replace("pkg:generic/", "pkg:kitx/")
}

/// Writes the fixture OSV database into `dir`: one malicious-packages
/// entry for [`MALICIOUS_PACKAGE`] (every version) and one vulnerability
/// for `kit-vulnerable` 1.0, both in [`STUB_ECOSYSTEM`].
pub fn osv_fixture_db(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir.join("malicious"))?;
    std::fs::create_dir_all(dir.join("vulns"))?;
    let mal = json!({
        "id": "MAL-2026-0001",
        "summary": format!("Malicious code in {MALICIOUS_PACKAGE} ({STUB_ECOSYSTEM})"),
        "affected": [{
            "package": { "ecosystem": STUB_ECOSYSTEM, "name": MALICIOUS_PACKAGE },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }],
            "database_specific": { "malicious-packages-origins": [{ "source": "kit" }] }
        }]
    });
    let vuln = json!({
        "id": "GHSA-kit0-0000-0001",
        "aliases": ["CVE-2026-0001"],
        "summary": "A fixture vulnerability",
        "database_specific": { "severity": "HIGH" },
        "affected": [{
            "package": { "ecosystem": STUB_ECOSYSTEM, "name": "kit-vulnerable" },
            "versions": ["1.0"]
        }]
    });
    std::fs::write(
        dir.join("malicious").join("MAL-2026-0001.json"),
        serde_json::to_vec_pretty(&mal)?,
    )?;
    std::fs::write(
        dir.join("vulns").join("GHSA-kit0-0000-0001.json"),
        serde_json::to_vec_pretty(&vuln)?,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kitx_is_the_stub_under_its_own_names() {
        let s = kitx_star();
        assert!(s.contains(KITX_MEDIA_TYPE));
        assert!(s.contains("name = \"kitx\""));
        assert!(s.contains("pkg:kitx/"));
        assert!(!s.contains("stubstar"));
        assert!(!s.contains("pkg:generic/"));
    }
}
