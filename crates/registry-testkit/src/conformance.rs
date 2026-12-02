//! Per-type conformance adapters (story 1.3 crit 8; review F7): the
//! type-specific steps of the snapshot scenario harness
//! (`crates/registry-server/tests/client_conformance.rs`), so a scenario
//! file of any repository type runs unchanged. Each repository type
//! supplies one with the type, and [`snapshot_adapter`] finds it by the
//! scenario file's `repo_type`; the harness itself names no type.
//!
//! Paths are relative to a repository view's base (`/{org}/{repo}/` or
//! `/{org}/{repo}@{date}/`) or to an upstream's base URL.

use crate::stub::stub_archive;
use registry_repo::types::RepoType;
use serde_json::{Value, json};

/// One thing a stub upstream of the type serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamItem {
    /// Under the upstream base URL, without a leading `/`.
    pub path: String,
    pub content_type: String,
    pub body: Vec<u8>,
    /// An index document (else a file).
    pub is_doc: bool,
}

/// What the snapshot scenario harness needs to know about one repository
/// type: how to publish a fixture, where its index documents and files
/// are, what a document lists, what an upstream serves, and how a refusal
/// is shaped.
pub trait SnapshotAdapter: Send + Sync {
    /// The repository type (its manifest name).
    fn repo_type(&self) -> &str;
    /// A fixture file of `name` `version` the type accepts: the upload
    /// path and the bytes.
    fn fixture(&self, name: &str, version: &str) -> (String, Vec<u8>);
    /// The root index document.
    fn root_index(&self) -> String;
    /// The index document of `package`.
    fn package_index(&self, package: &str) -> String;
    /// The download of the fixture file of `name` `version`.
    fn file(&self, name: &str, version: &str) -> String;
    /// The versions a package index document lists.
    fn listed_versions(&self, body: &[u8]) -> Vec<String>;
    /// The packages a root index document lists.
    fn listed_packages(&self, body: &[u8]) -> Vec<String>;
    /// What an upstream holding the fixture files `files` (`(name,
    /// version)`) serves, for a proxy of the type.
    fn upstream(&self, files: &[(String, String)]) -> Vec<UpstreamItem>;
    /// The registry error code a refusal in the type's shape carries, if
    /// it can be read from the body.
    fn error_code(&self, body: &[u8]) -> Option<String>;
}

/// The snapshot adapter supplied with repository type `repo_type`, if the
/// test fixtures have one. Ecosystem epics add theirs here with their
/// types.
pub fn snapshot_adapter(repo_type: &str) -> Option<Box<dyn SnapshotAdapter>> {
    match repo_type {
        "stub" => Some(Box::new(StubSnapshotAdapter::new())),
        _ => None,
    }
}

/// The stub type's adapter (api-v1 `x-non-api-routes.stub_type_routes`).
/// [`StubSnapshotAdapter::named`] drives
/// [`StubType::named`](crate::stub::StubType::named).
pub struct StubSnapshotAdapter {
    repo_type: String,
}

impl Default for StubSnapshotAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl StubSnapshotAdapter {
    pub fn new() -> Self {
        Self::named("stub")
    }

    /// The adapter for the stub type registered under another name.
    pub fn named(name: &str) -> Self {
        Self {
            repo_type: name.to_owned(),
        }
    }

    fn filename(name: &str, version: &str) -> String {
        format!("{name}-{version}.tar.gz")
    }

    fn strings(body: &[u8], key: &str, field: Option<&str>) -> Vec<String> {
        let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        v[key]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| match field {
                        Some(f) => x[f].as_str(),
                        None => x.as_str(),
                    })
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl SnapshotAdapter for StubSnapshotAdapter {
    fn repo_type(&self) -> &str {
        &self.repo_type
    }

    fn fixture(&self, name: &str, version: &str) -> (String, Vec<u8>) {
        (
            format!("upload/{name}/{version}/{}", Self::filename(name, version)),
            stub_archive(name, version, None, None),
        )
    }

    fn root_index(&self) -> String {
        "simple/".to_owned()
    }

    fn package_index(&self, package: &str) -> String {
        format!("simple/{package}/")
    }

    fn file(&self, name: &str, version: &str) -> String {
        format!("files/{name}/{version}/{}", Self::filename(name, version))
    }

    fn listed_versions(&self, body: &[u8]) -> Vec<String> {
        Self::strings(body, "files", Some("version"))
    }

    fn listed_packages(&self, body: &[u8]) -> Vec<String> {
        Self::strings(body, "packages", None)
    }

    fn upstream(&self, files: &[(String, String)]) -> Vec<UpstreamItem> {
        use sha2::Digest;
        let doc = |path: String, body: Value| UpstreamItem {
            path,
            content_type: "application/json".to_owned(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
            is_doc: true,
        };
        let mut names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        let mut out = vec![doc(self.root_index(), json!({ "packages": names }))];
        for name in names {
            let mut listed = Vec::new();
            for (_, version) in files.iter().filter(|(n, _)| n == name) {
                let bytes = self.fixture(name, version).1;
                let path = self.file(name, version);
                listed.push(json!({
                    "version": version,
                    "filename": Self::filename(name, version),
                    "sha256": hex::encode(sha2::Sha256::digest(&bytes)),
                    "url": format!("/{path}"),
                    "yanked": false,
                }));
                out.push(UpstreamItem {
                    path,
                    content_type: "application/octet-stream".to_owned(),
                    body: bytes,
                    is_doc: false,
                });
            }
            out.push(doc(
                self.package_index(name),
                json!({ "name": name, "files": listed }),
            ));
        }
        out
    }

    fn error_code(&self, body: &[u8]) -> Option<String> {
        // The stub's native shape is the envelope itself.
        let v: Value = serde_json::from_slice(body).ok()?;
        v["code"].as_str().map(str::to_owned)
    }
}

/// Whether `adapter` drives `t` (its name matches the type's manifest).
pub fn drives(adapter: &dyn SnapshotAdapter, t: &dyn RepoType) -> bool {
    adapter.repo_type() == t.manifest().name
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stub::StubType;

    #[test]
    fn the_stub_adapter_is_found_by_type_and_speaks_the_stub_shape() {
        let a = snapshot_adapter("stub").expect("the stub type supplies one");
        assert!(drives(a.as_ref(), &StubType::new()));
        assert!(snapshot_adapter("pypi").is_none());
        assert!(drives(
            &StubSnapshotAdapter::named("alt"),
            &StubType::named("alt")
        ));
        let up = a.upstream(&[("p".into(), "1.0".into()), ("p".into(), "2.0".into())]);
        let doc = up.iter().find(|i| i.path == "simple/p/").unwrap();
        assert_eq!(a.listed_versions(&doc.body), ["1.0", "2.0"]);
        let root = up.iter().find(|i| i.path == "simple/").unwrap();
        assert_eq!(a.listed_packages(&root.body), ["p"]);
        assert_eq!(up.iter().filter(|i| !i.is_doc).count(), 2);
        assert_eq!(
            a.error_code(br#"{"code":"artifact.quarantined"}"#)
                .as_deref(),
            Some("artifact.quarantined")
        );
    }
}
