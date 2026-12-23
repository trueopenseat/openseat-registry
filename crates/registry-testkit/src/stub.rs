//! The stub repository type.

use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use registry_repo::types::*;
use registry_types::Error;
use serde::Deserialize;
use serde_json::json;
use std::io::Read;

pub const STUB_MEDIA_TYPE: &str = "application/vnd.openseat.stub.archive";

/// Most bytes read out of an archive, and most entries walked.
const MAX_UNPACKED: u64 = 16 << 20;
const MAX_ENTRIES: usize = 1000;
const MAX_MANIFEST: u64 = 64 << 10;

/// The stub type: routes and archive format of api-v1
/// `x-non-api-routes.stub_type_routes`.
pub struct StubType {
    manifest: Manifest,
    routes: Vec<Route>,
}

impl Default for StubType {
    fn default() -> Self {
        Self::new()
    }
}

impl StubType {
    /// The stub type, named `stub`.
    pub fn new() -> Self {
        Self::named("stub")
    }

    /// The stub type under another name, with that name's default
    /// first-fetch hold (`pypi` → 12 s): lets tests prove per-type hold
    /// defaults without a real ecosystem type. Test fixtures only.
    pub fn named(name: &str) -> Self {
        let route = |method, pattern: &str, kind| Route {
            method,
            pattern: pattern.to_owned(),
            kind,
            package: None,
        };
        Self {
            manifest: Manifest {
                name: name.to_owned(),
                api: 1,
                media_types: vec![STUB_MEDIA_TYPE.to_owned()],
                default_hold: default_hold(name),
                purl_type: "generic".to_owned(),
                variants: Vec::new(),
                redirect_unnormalised: false,
                sidecars: Vec::new(),
                aggregates: Vec::new(),
                params: Vec::new(),
            },
            routes: vec![
                route(
                    Method::Get,
                    "simple/",
                    RouteKind::IndexDoc {
                        key: "simple/".to_owned(),
                    },
                ),
                route(
                    Method::Get,
                    "simple/{package}/",
                    RouteKind::IndexDoc {
                        key: "simple/{package}/".to_owned(),
                    },
                ),
                route(
                    Method::Get,
                    "files/{package}/{version}/{filename}",
                    RouteKind::Blob,
                ),
                route(
                    Method::Put,
                    "upload/{package}/{version}/{filename}",
                    RouteKind::Upload,
                ),
            ],
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StubToml {
    name: String,
    version: String,
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    scan_delay_ms: Option<u64>,
    /// Story 3.2: what the `findings` verdict's finding is (`vuln`,
    /// `secret`, `ai-risk`, `policy`; default `policy`).
    #[serde(default)]
    finding_kind: Option<String>,
    /// Its severity (default `high`).
    #[serde(default)]
    severity: Option<String>,
    /// Its id (default `STUB-VULN-1`).
    #[serde(default)]
    finding_id: Option<String>,
    /// E04 story 4.4: the `licence` fact a policy script reads.
    #[serde(default)]
    licence: Option<String>,
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

fn is_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

/// Reads `STUB.toml` out of a `.tar.gz` without extracting anything.
fn read_manifest(archive: &ArchiveReader) -> Result<String, TypeError> {
    let gz = MultiGzDecoder::new(archive.stream()).take(MAX_UNPACKED);
    let mut archive = tar::Archive::new(gz);
    let entries = archive
        .entries()
        .map_err(|e| TypeError::new("stub.not_an_archive", e.to_string()))?;
    for (i, entry) in entries.enumerate() {
        if i >= MAX_ENTRIES {
            return Err(TypeError::new(
                "stub.too_many_entries",
                "the archive has too many entries",
            ));
        }
        let entry = entry.map_err(|e| TypeError::new("stub.not_an_archive", e.to_string()))?;
        let path = entry
            .path()
            .map_err(|e| TypeError::new("stub.not_an_archive", e.to_string()))?
            .to_string_lossy()
            .into_owned();
        if path != "STUB.toml" {
            continue;
        }
        if !entry.header().entry_type().is_file() {
            return Err(TypeError::new(
                "stub.bad_manifest",
                "STUB.toml is not a regular file",
            ));
        }
        let mut text = String::new();
        entry
            .take(MAX_MANIFEST)
            .read_to_string(&mut text)
            .map_err(|e| TypeError::new("stub.bad_manifest", e.to_string()))?;
        return Ok(text);
    }
    Err(TypeError::new(
        "stub.missing_manifest",
        "the archive has no STUB.toml",
    ))
}

impl RepoType for StubType {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }

    fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
        let n = raw.to_ascii_lowercase();
        if is_name(&n) {
            Ok(n)
        } else {
            Err(TypeError::new(
                "stub.invalid_name",
                format!("`{raw}` is not a package name"),
            ))
        }
    }

    fn validate(
        &self,
        up: &UploadInput,
        archive: &ArchiveReader,
    ) -> Result<ValidatedArtifact, TypeError> {
        if !is_version(&up.version) {
            return Err(TypeError::new(
                "stub.invalid_version",
                "the version is not valid",
            ));
        }
        let expected = format!("{}-{}.tar.gz", up.package, up.version);
        if up.filename != expected {
            return Err(TypeError::new(
                "stub.invalid_filename",
                format!("the file must be named {expected}"),
            ));
        }
        let text = read_manifest(archive)?;
        let m: StubToml = toml::from_str(&text)
            .map_err(|e| TypeError::new("stub.bad_manifest", e.message().to_owned()))?;
        if self.normalise_name(&m.name)? != up.package || m.version != up.version {
            return Err(TypeError::new(
                "stub.manifest_mismatch",
                "STUB.toml names another package or version than the upload path",
            ));
        }
        let verdict = m.verdict.unwrap_or_else(|| "clean".to_owned());
        if !["clean", "findings", "malicious"].contains(&verdict.as_str()) {
            return Err(TypeError::new(
                "stub.bad_manifest",
                "verdict must be clean, findings or malicious",
            ));
        }
        Ok(ValidatedArtifact {
            package: up.package.clone(),
            version: up.version.clone(),
            filename: up.filename.clone(),
            media_type: STUB_MEDIA_TYPE.to_owned(),
            purl: format!("pkg:generic/{}@{}", up.package, up.version),
            sidecars: Vec::new(),
        })
    }

    fn facts(
        &self,
        a: &ValidatedArtifact,
        archive: &ArchiveReader,
    ) -> Result<serde_json::Value, TypeError> {
        let m = read_manifest(archive)
            .ok()
            .and_then(|t| toml::from_str::<StubToml>(&t).ok());
        let verdict = m
            .as_ref()
            .and_then(|m| m.verdict.clone())
            .unwrap_or_else(|| "clean".to_owned());
        let delay = m.as_ref().and_then(|m| m.scan_delay_ms).unwrap_or(0);
        let mut extra = json!({ "verdict": verdict, "scan_delay_ms": delay });
        if let Some(m) = &m {
            for (k, v) in [
                ("finding_kind", &m.finding_kind),
                ("severity", &m.severity),
                ("finding_id", &m.finding_id),
            ] {
                if let Some(v) = v {
                    extra[k] = json!(v);
                }
            }
        }
        let mut facts = json!({
            "purl": a.purl,
            "name": a.package,
            "version": a.version,
            "extra": extra,
        });
        if let Some(l) = m.as_ref().and_then(|m| m.licence.as_ref()) {
            facts["licence"] = json!(l);
        }
        Ok(facts)
    }

    fn render_package(
        &self,
        ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError> {
        let files: Vec<_> = files
            .iter()
            .map(|f| {
                json!({
                    "version": f.version,
                    "filename": f.filename,
                    "sha256": f.digest.map(|d| d.hex()),
                    "url": format!("{}/files/{}/{}/{}", ctx.base_path, package, f.version, f.filename),
                    "yanked": f.yanked,
                })
            })
            .collect();
        let body = json!({ "name": package, "files": files });
        Ok(vec![Doc {
            key: format!("simple/{package}/"),
            variant: "default".to_owned(),
            media_type: "application/json".to_owned(),
            bytes: serde_json::to_vec(&body).unwrap_or_default(),
        }])
    }

    fn render_root(&self, _ctx: &RenderCtx, packages: &[String]) -> Result<Vec<Doc>, TypeError> {
        let body = json!({ "packages": packages });
        Ok(vec![Doc {
            key: "simple/".to_owned(),
            variant: "default".to_owned(),
            media_type: "application/json".to_owned(),
            bytes: serde_json::to_vec(&body).unwrap_or_default(),
        }])
    }

    fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
        vec![(format!("simple/{package}/"), "default".to_owned())]
    }

    fn shape_error(&self, e: &Error) -> ShapedError {
        // The stub's native shape is the envelope itself.
        ShapedError {
            content_type: "application/json".to_owned(),
            body: serde_json::to_vec(e).unwrap_or_default(),
        }
    }

    fn upstream(&self) -> Option<&dyn UpstreamCodec> {
        Some(&StubCodec)
    }
}

/// The stub upstream protocol: the stub's own index documents. A package
/// document is `{name, files: [{version, filename, sha256?, url}]}` at
/// `{base}/simple/{package}/`; the top list is the root `{packages}`.
pub struct StubCodec;

#[derive(Deserialize)]
struct UpstreamDoc {
    files: Vec<UpstreamDocFile>,
}

#[derive(Deserialize)]
struct UpstreamDocFile {
    version: String,
    filename: String,
    #[serde(default)]
    sha256: Option<String>,
    url: String,
}

#[derive(Deserialize)]
struct UpstreamRoot {
    packages: Vec<String>,
}

impl UpstreamCodec for StubCodec {
    fn package_url(&self, base: &str, package: &str) -> String {
        format!("{}/simple/{package}/", base.trim_end_matches('/'))
    }

    fn parse_package(&self, package: &str, body: &[u8]) -> Result<Vec<UpstreamEntry>, TypeError> {
        let doc: UpstreamDoc = serde_json::from_slice(body)
            .map_err(|e| TypeError::new("stub.bad_upstream", e.to_string()))?;
        let mut out: Vec<UpstreamEntry> = doc
            .files
            .into_iter()
            .filter(|f| {
                is_version(&f.version) && f.filename == format!("{package}-{}.tar.gz", f.version)
            })
            .map(|f| UpstreamEntry {
                version: f.version,
                filename: f.filename,
                url: f.url,
                sha256: f.sha256,
                ..UpstreamEntry::default()
            })
            .collect();
        out.sort_by(|a, b| compare_versions(&a.version, &b.version));
        Ok(out)
    }

    fn top_url(&self, base: &str, _n: u32) -> Option<String> {
        Some(format!("{}/simple/", base.trim_end_matches('/')))
    }

    fn parse_top(&self, body: &[u8]) -> Result<Vec<String>, TypeError> {
        let root: UpstreamRoot = serde_json::from_slice(body)
            .map_err(|e| TypeError::new("stub.bad_upstream", e.to_string()))?;
        Ok(root.packages)
    }
}

/// A `.tar.gz` of the given entries.
pub fn tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    for (path, data) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_mtime(0);
        header.set_cksum();
        builder
            .append_data(&mut header, path, *data)
            .expect("in-memory tar");
    }
    builder
        .into_inner()
        .and_then(|gz| gz.finish())
        .expect("in-memory gzip")
}

/// A stub archive whose `findings` verdict declares one finding of
/// `kind` and `severity` with id `id` (story 3.2).
pub fn stub_archive_finding(
    name: &str,
    version: &str,
    kind: &str,
    severity: &str,
    id: &str,
) -> Vec<u8> {
    let toml = format!(
        "name = \"{name}\"\nversion = \"{version}\"\nverdict = \"findings\"\nfinding_kind = \"{kind}\"\nseverity = \"{severity}\"\nfinding_id = \"{id}\"\n"
    );
    tar_gz(&[
        ("STUB.toml", toml.as_bytes()),
        ("README", b"a stub package\n"),
    ])
}

/// A valid, clean stub archive whose `licence` fact is `licence` (E04
/// story 4.4).
pub fn stub_archive_licensed(name: &str, version: &str, licence: &str) -> Vec<u8> {
    let toml = format!("name = \"{name}\"\nversion = \"{version}\"\nlicence = \"{licence}\"\n");
    tar_gz(&[
        ("STUB.toml", toml.as_bytes()),
        ("README", b"a stub package\n"),
    ])
}

/// A valid stub archive.
pub fn stub_archive(
    name: &str,
    version: &str,
    verdict: Option<&str>,
    delay_ms: Option<u64>,
) -> Vec<u8> {
    let mut toml = format!("name = \"{name}\"\nversion = \"{version}\"\n");
    if let Some(v) = verdict {
        toml.push_str(&format!("verdict = \"{v}\"\n"));
    }
    if let Some(d) = delay_ms {
        toml.push_str(&format!("scan_delay_ms = {d}\n"));
    }
    tar_gz(&[
        ("STUB.toml", toml.as_bytes()),
        ("README", b"a stub package\n"),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up(p: &str, v: &str) -> UploadInput {
        UploadInput {
            package: p.into(),
            version: v.into(),
            filename: format!("{p}-{v}.tar.gz"),
            size: 0,
            source: Default::default(),
            upstream_meta: None,
        }
    }

    #[test]
    fn validates_a_stub_archive_by_parsing_only() {
        let t = StubType::new();
        let bytes = stub_archive("demo", "1.0", Some("findings"), Some(5));
        let v = t
            .validate(
                &up("demo", "1.0"),
                &ArchiveReader::from_bytes(bytes.clone()),
            )
            .unwrap();
        assert_eq!(v.purl, "pkg:generic/demo@1.0");
        let facts = t.facts(&v, &ArchiveReader::from_bytes(bytes)).unwrap();
        assert_eq!(facts["extra"]["verdict"], "findings");
        assert_eq!(facts["extra"]["scan_delay_ms"], 5);
    }

    #[test]
    fn refuses_bad_archives() {
        let t = StubType::new();
        let code = |bytes: &[u8], u: UploadInput| {
            t.validate(&u, &ArchiveReader::from_bytes(bytes.to_vec()))
                .unwrap_err()
                .code
        };
        assert_eq!(code(b"not gzip", up("demo", "1.0")), "stub.not_an_archive");
        assert_eq!(
            code(&tar_gz(&[("README", b"x")]), up("demo", "1.0")),
            "stub.missing_manifest"
        );
        assert_eq!(
            code(&stub_archive("other", "1.0", None, None), up("demo", "1.0")),
            "stub.manifest_mismatch"
        );
        assert_eq!(
            code(
                &tar_gz(&[(
                    "STUB.toml",
                    b"name = \"demo\"\nversion = \"1.0\"\nrun = \"rm -rf /\"\n"
                )]),
                up("demo", "1.0")
            ),
            "stub.bad_manifest"
        );
        let mut u = up("demo", "1.0");
        u.filename = "../x".into();
        assert_eq!(
            code(&stub_archive("demo", "1.0", None, None), u),
            "stub.invalid_filename"
        );
    }

    #[test]
    fn the_codec_reads_upstream_documents_oldest_first() {
        let c = StubCodec;
        assert_eq!(
            c.package_url("http://u/x/", "demo"),
            "http://u/x/simple/demo/"
        );
        let body = br#"{"name":"demo","files":[
            {"version":"1.10","filename":"demo-1.10.tar.gz","sha256":"ab","url":"/f/1.10"},
            {"version":"1.9","filename":"demo-1.9.tar.gz","url":"/f/1.9"},
            {"version":"2","filename":"../evil","url":"/f/x"}]}"#;
        let e = c.parse_package("demo", body).unwrap();
        let v: Vec<&str> = e.iter().map(|e| e.version.as_str()).collect();
        assert_eq!(v, ["1.9", "1.10"], "ordered, mismatched names dropped");
        assert_eq!(e[1].sha256.as_deref(), Some("ab"));
        assert!(c.parse_package("demo", b"nope").is_err());
        assert_eq!(
            c.parse_top(br#"{"packages":["a","b"]}"#).unwrap(),
            ["a", "b"]
        );
        assert_eq!(
            StubType::named("pypi").manifest().default_hold.as_secs(),
            12
        );
        assert_eq!(StubType::new().manifest().default_hold.as_secs(), 30);
    }

    #[test]
    fn renders_are_deterministic_and_relative() {
        let t = StubType::new();
        let ctx = RenderCtx {
            base_path: "/default/stubs".into(),
            public_url: "http://a".into(),
            repo_id: String::new(),
            params: Default::default(),
            upstream_index: None,
        };
        let f = MemberFileView {
            version: "1.0".into(),
            filename: "demo-1.0.tar.gz".into(),
            digest: Some(registry_types::Digest::from_bytes([1; 32])),
            size: 3,
            yanked: false,
            facts: json!({}),
            uploaded_at: None,
            yank_reason: None,
            yanked_at: None,
            provenance: false,
            tags: Vec::new(),
            deprecated: None,
        };
        let a = t
            .render_package(&ctx, "demo", std::slice::from_ref(&f))
            .unwrap();
        let b = t.render_package(&ctx, "demo", &[f]).unwrap();
        assert_eq!(a, b);
        let v: serde_json::Value = serde_json::from_slice(&a[0].bytes).unwrap();
        assert_eq!(
            v["files"][0]["url"],
            "/default/stubs/files/demo/1.0/demo-1.0.tar.gz"
        );
        assert_eq!(a[0].key, "simple/demo/");
    }
}
