//! Host API v1 (ADR-003; spine AD-11): a Starlark repository type is a
//! manifest plus pure functions — `validate(upload)`, `facts(artifact)`,
//! `render_package(ctx, package, files)` and `render_root(ctx, names)` —
//! behind the same [`RepoType`] trait as native types. The host owns HTTP,
//! auth, ranges, ETags, caching, name normalisation and error shapes.
//!
//! This crate never imports `starlark`: it speaks JSON to the
//! `openseat-starlark-host` facade (spike 4.1's crate-ownership ruling).
//!
//! A limit breach is fatal: the call fails with `ext.limit_exceeded`, so the
//! upload is rejected and nothing undecided is served.

mod archive;
mod host;
pub mod kit;
pub mod manifest;

use host::{Phase, RegistryHost};
use manifest::NameRule;
use openseat_starlark_host::{Failure, Json, Limits, Outcome, Script};
use registry_repo::types::*;
use registry_types::Error;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The type code of a call that reached a limit.
pub const LIMIT_EXCEEDED: &str = "ext.limit_exceeded";
/// The type code of a script error (a bug in the script).
pub const SCRIPT_ERROR: &str = "ext.script_error";
/// The type code of a returned value of the wrong shape.
pub const BAD_RESULT: &str = "ext.bad_result";

const PRELUDE: &str = include_str!("prelude.star");
const FUNCTIONS: &[&str] = &["validate", "facts", "render_package", "render_root"];

/// Per-function limits (spike 4.1 proposal; see the findings note).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtLimits {
    pub load: Limits,
    pub validate: Limits,
    pub facts: Limits,
    pub render_package: Limits,
    pub render_root: Limits,
}

impl Default for ExtLimits {
    fn default() -> Self {
        let mib = 1u64 << 20;
        Self {
            load: Limits {
                ticks: 100_000,
                heap: 16 * mib,
                wall: Duration::from_millis(500),
                result_nodes: 1,
                result_text: 0,
            },
            validate: Limits {
                ticks: 1_000_000,
                heap: 64 * mib,
                wall: Duration::from_secs(2),
                result_nodes: 100,
                result_text: 64 << 10,
            },
            facts: Limits {
                ticks: 1_000_000,
                heap: 64 * mib,
                wall: Duration::from_secs(2),
                result_nodes: 10_000,
                result_text: mib as usize,
            },
            render_package: Limits {
                ticks: 2_000_000,
                heap: 64 * mib,
                wall: Duration::from_secs(1),
                result_nodes: 200_000,
                result_text: 16 * mib as usize,
            },
            render_root: Limits {
                ticks: 5_000_000,
                heap: 256 * mib,
                wall: Duration::from_secs(5),
                result_nodes: 1_000_000,
                result_text: 64 * mib as usize,
            },
        }
    }
}

/// A Starlark repository type.
pub struct StarlarkType {
    script: Script,
    manifest: Manifest,
    routes: Vec<Route>,
    names: NameRule,
    limits: ExtLimits,
    /// Facts computed by `validate` (the trait's `facts` cannot fail, so a
    /// breach must surface in `validate`), by upload, a few at a time.
    facts_cache: Mutex<Vec<(String, Json)>>,
}

impl std::fmt::Debug for StarlarkType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StarlarkType")
            .field("name", &self.manifest.name)
            .field("digest", &self.script.digest())
            .finish()
    }
}

fn failure_to_type_error(function: &str, f: Failure) -> TypeError {
    match f {
        Failure::Limit { kind, message } => TypeError::new(
            LIMIT_EXCEEDED,
            format!("{function}: {} limit: {message}", kind.as_str()),
        ),
        Failure::Fail { code, message } => TypeError::new(&code, message),
        Failure::Script(message) => TypeError::new(SCRIPT_ERROR, format!("{function}: {message}")),
    }
}

fn string_field(o: &Json, key: &str) -> Option<String> {
    o.get(key).and_then(Json::as_str).map(str::to_owned)
}

impl StarlarkType {
    /// Loads a script. `file_name` names it in messages.
    pub fn load(file_name: &str, text: &str, limits: ExtLimits) -> Result<Self, String> {
        let out = Script::load(
            file_name,
            text,
            PRELUDE,
            FUNCTIONS,
            &limits.load,
            RegistryHost::new(Phase::Load),
        );
        let (script, host) = out.result.map_err(|f| match f {
            Failure::Limit { kind, message } => {
                format!("{LIMIT_EXCEEDED}: {} limit: {message}", kind.as_str())
            }
            Failure::Fail { code, message } => format!("{code}: {message}"),
            Failure::Script(m) => m,
        })?;
        let declared = host
            .declared
            .ok_or("the script does not call repo_type(...)")?;
        let d = manifest::parse(&declared)?;
        Ok(Self {
            script,
            manifest: d.manifest,
            routes: d.routes,
            names: d.names,
            limits,
            facts_cache: Mutex::new(Vec::new()),
        })
    }

    /// Lowercase hex sha256 of the script.
    pub fn digest(&self) -> &str {
        self.script.digest()
    }

    pub fn limits(&self) -> &ExtLimits {
        &self.limits
    }

    fn host(&self, phase: Phase, archive: Option<Arc<[u8]>>) -> RegistryHost {
        RegistryHost {
            phase,
            archive,
            names: Some(self.names.clone()),
            declared: None,
        }
    }

    /// Calls `function`, one of the four Host API functions, directly (the
    /// kit and the timing run use it). Any other name is a script error.
    pub fn call(&self, function: &str, args: Vec<Json>, archive: Option<&[u8]>) -> Outcome<Json> {
        let (phase, limits) = match function {
            "validate" => (Phase::Validate, &self.limits.validate),
            "facts" => (Phase::Facts, &self.limits.facts),
            "render_package" => (Phase::Render, &self.limits.render_package),
            "render_root" => (Phase::Render, &self.limits.render_root),
            other => {
                return Outcome {
                    result: Err(Failure::Script(format!(
                        "`{other}` is not a Host API function; the host calls only {}",
                        FUNCTIONS.join(", ")
                    ))),
                    usage: Default::default(),
                };
            }
        };
        let host = self.host(phase, archive.map(Arc::from));
        self.script.call(function, args, limits, host)
    }

    fn run(
        &self,
        function: &str,
        args: Vec<Json>,
        archive: Option<&[u8]>,
    ) -> Result<Json, TypeError> {
        self.call(function, args, archive)
            .result
            .map_err(|f| failure_to_type_error(function, f))
    }

    fn facts_of(&self, a: &ValidatedArtifact, archive: &[u8]) -> Result<Json, TypeError> {
        let arg = json!({
            "package": a.package, "version": a.version, "filename": a.filename,
            "media_type": a.media_type, "purl": a.purl,
        });
        let facts = self.run("facts", vec![arg], Some(archive))?;
        if !facts.is_object() {
            return Err(TypeError::new(BAD_RESULT, "facts: must return a dict"));
        }
        Ok(facts)
    }

    fn render_ctx(ctx: &RenderCtx) -> Json {
        json!({ "base_path": ctx.base_path, "public_url": ctx.public_url })
    }

    fn docs(&self, function: &str, out: Json) -> Result<Vec<Doc>, TypeError> {
        let bad = |m: &str| TypeError::new(BAD_RESULT, format!("{function}: {m}"));
        let list = out
            .as_array()
            .ok_or_else(|| bad("must return a list of doc(...)"))?;
        list.iter()
            .map(|d| {
                let key = string_field(d, "key").ok_or_else(|| bad("a doc needs a key"))?;
                let bytes = match (d.get("json"), d.get("text")) {
                    (Some(j), None | Some(Json::Null)) if !j.is_null() => {
                        serde_json::to_vec(j).map_err(|e| bad(&e.to_string()))?
                    }
                    (None | Some(Json::Null), Some(Json::String(t))) => t.clone().into_bytes(),
                    _ => return Err(bad("a doc has exactly one of json and text")),
                };
                Ok(Doc {
                    key,
                    variant: string_field(d, "variant").unwrap_or_else(|| "default".to_owned()),
                    media_type: string_field(d, "media_type")
                        .ok_or_else(|| bad("a doc needs a media_type"))?,
                    bytes,
                })
            })
            .collect()
    }
}

/// The facts cache key: the archive's content, not just its name, so two
/// uploads of one file name with different bytes never share facts.
fn cache_key(a: &ValidatedArtifact, archive: &[u8]) -> String {
    use sha2::Digest;
    format!(
        "{}\0{}\0{}",
        a.purl,
        a.filename,
        hex::encode(sha2::Sha256::digest(archive))
    )
}

impl RepoType for StarlarkType {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    fn routes(&self) -> &[Route] {
        &self.routes
    }

    fn normalise_name(&self, raw: &str) -> Result<String, TypeError> {
        self.names.normalise(raw).ok_or_else(|| {
            TypeError::new(&self.names.code, format!("`{raw}` is not a package name"))
        })
    }

    fn validate(
        &self,
        up: &UploadInput,
        archive: &dyn ArchiveReader,
    ) -> Result<ValidatedArtifact, TypeError> {
        let bytes = archive.bytes();
        let arg = json!({
            "package": up.package, "version": up.version,
            "filename": up.filename, "size": up.size,
        });
        let out = self.run("validate", vec![arg], Some(bytes))?;
        let bad = || TypeError::new(BAD_RESULT, "validate: must return artifact(...)");
        let a = ValidatedArtifact {
            package: string_field(&out, "package").ok_or_else(bad)?,
            version: string_field(&out, "version").ok_or_else(bad)?,
            filename: string_field(&out, "filename").ok_or_else(bad)?,
            media_type: string_field(&out, "media_type").ok_or_else(bad)?,
            purl: string_field(&out, "purl").ok_or_else(bad)?,
        };
        // The host owns identity: a script cannot move an upload elsewhere.
        if a.package != up.package || a.version != up.version || a.filename != up.filename {
            return Err(TypeError::new(
                BAD_RESULT,
                "validate: the artifact names another package, version or file than the upload",
            ));
        }
        if !self.manifest.media_types.contains(&a.media_type) {
            return Err(TypeError::new(
                BAD_RESULT,
                "validate: the media type is not one the manifest declares",
            ));
        }
        let facts = self.facts_of(&a, bytes)?;
        let mut cache = self.facts_cache.lock().unwrap_or_else(|p| p.into_inner());
        if cache.len() >= 16 {
            cache.remove(0);
        }
        cache.push((cache_key(&a, bytes), facts));
        Ok(a)
    }

    fn facts(&self, a: &ValidatedArtifact, archive: &dyn ArchiveReader) -> Json {
        let key = cache_key(a, archive.bytes());
        {
            let mut cache = self.facts_cache.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(i) = cache.iter().position(|(k, _)| *k == key) {
                return cache.remove(i).1;
            }
        }
        self.facts_of(a, archive.bytes()).unwrap_or_else(
            |e| json!({ "extra": { "ext_error": { "code": e.code, "message": e.message } } }),
        )
    }

    fn render_package(
        &self,
        ctx: &RenderCtx,
        package: &str,
        files: &[MemberFileView],
    ) -> Result<Vec<Doc>, TypeError> {
        let files: Vec<Json> = files
            .iter()
            .map(|f| {
                json!({
                    "version": f.version, "filename": f.filename, "sha256": f.digest.hex(),
                    "size": f.size, "yanked": f.yanked, "facts": f.facts,
                })
            })
            .collect();
        let out = self.run(
            "render_package",
            vec![Self::render_ctx(ctx), json!(package), Json::Array(files)],
            None,
        )?;
        self.docs("render_package", out)
    }

    fn render_root(&self, ctx: &RenderCtx, packages: &[String]) -> Result<Vec<Doc>, TypeError> {
        let out = self.run(
            "render_root",
            vec![Self::render_ctx(ctx), json!(packages)],
            None,
        )?;
        self.docs("render_root", out)
    }

    fn package_doc_keys(&self, package: &str) -> Vec<(String, String)> {
        self.routes
            .iter()
            .filter_map(|r| match &r.kind {
                RouteKind::IndexDoc { key } if key.contains("{package}") => {
                    Some((key.replace("{package}", package), "default".to_owned()))
                }
                _ => None,
            })
            .collect()
    }

    fn shape_error(&self, e: &Error) -> ShapedError {
        // Host-owned: extension types answer with the envelope (OQ-24).
        ShapedError {
            content_type: "application/json".to_owned(),
            body: serde_json::to_vec(e).unwrap_or_default(),
        }
    }
}
