//! The system-requirements API (story 5.3; E05 R7): a type's `json_api`
//! route named `sysreqs` (Host API 1) answers, from the vendored r-hub
//! rules, what system packages a package version needs on a distribution
//! release, in Posit Package Manager's shapes:
//!
//! - `GET …?pkgname=<package>[&version=<v>]&distribution=<d>&release=<r>`:
//!   `{"requirements": [{"name", "requirements": {"packages",
//!   "install_scripts", "pre_install", "post_install"}}], …}` from the
//!   requirements text of that version's files (its newest listed one by
//!   default) as the view lists them;
//! - `POST …?distribution=<d>&release=<r>` with a DESCRIPTION-like body
//!   (pak with `R_PKG_SYSREQS2=false`): `{"name", "pre_install",
//!   "install_scripts", "post_install", "packages", …}` for its
//!   `SystemRequirements` field.
//!
//! Both add `rules_version`. A package the view does not list answers as
//! any unknown path (`404 request.not_found`); a distribution release the
//! rules do not know is `400 request.invalid`. Nothing here runs a type.

use super::State;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method as HttpMethod, StatusCode, header};
use axum::response::Response;
use registry_repo::sysreqs::{self, FACTS_KEY, Platform, Resolution};
use registry_repo::types::{MemberFileView, compare_versions};
use registry_repo::views::View;
use registry_store::Repository;
use registry_types::{Error, RegistryCode, Visibility};
use serde_json::{Value, json};
use std::collections::HashMap;

/// The largest `POST` body read: a DESCRIPTION's worth.
const MAX_BODY: usize = 1 << 20;

/// The longest `SystemRequirements` text matched against the rules
/// (review F10): every rule's patterns run over it, so a reader may not
/// make one request cost a megabyte per rule. Real fields are a few
/// hundred bytes.
pub(super) const MAX_FIELD: usize = 16 << 10;

fn invalid(field: &str, problem: &str) -> Error {
    Error::new(RegistryCode::RequestInvalid, format!("{field}: {problem}"))
        .with_detail(json!({ "field": field, "problem": problem }))
}

fn no_package() -> Error {
    Error::new(RegistryCode::RequestNotFound, "no such package")
}

/// A file's requirements text, when the type read the file (any type:
/// review F36): `facts.extra.system_requirements`, empty when absent.
fn requirements_of(f: &MemberFileView) -> Option<String> {
    // Not read yet (no facts): a proxy file only observed upstream.
    let extra = f.facts.get("extra").filter(|e| e.is_object())?;
    Some(
        extra[FACTS_KEY]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_default(),
    )
}

fn steps(r: &Resolution) -> Value {
    json!({
        "packages": r.packages,
        "pre_install": r.pre_install,
        "install_scripts": r.install_scripts,
        "post_install": r.post_install,
    })
}

pub(super) async fn answer(
    state: &State,
    r: &Repository,
    view: &View,
    req: Request,
) -> Result<Response, Error> {
    let q: HashMap<String, String> =
        axum::extract::Query::<HashMap<String, String>>::try_from_uri(req.uri())
            .map(|q| q.0)
            .map_err(|_| invalid("query", "not a query string"))?;
    let rules = sysreqs::rules();
    let text = |k: &str| q.get(k).map(|v| v.trim()).filter(|v| !v.is_empty());
    let distribution = text("distribution").ok_or_else(|| invalid("distribution", "missing"))?;
    let release = text("release").ok_or_else(|| invalid("release", "missing"))?;
    let platform: Platform = rules.platform(distribution, release).ok_or_else(|| {
        invalid(
            "distribution",
            "a distribution release the rules do not know",
        )
    })?;
    let mut out = if req.method() == HttpMethod::POST {
        let body = axum::body::to_bytes(req.into_body(), MAX_BODY)
            .await
            .map_err(|_| invalid("body", "larger than 1 MiB"))?;
        let body = String::from_utf8_lossy(&body);
        let name = body
            .lines()
            .find_map(|l| l.strip_prefix("Package:"))
            .map(str::trim)
            .unwrap_or("");
        let field = sysreqs::requirements_field(&body);
        if field.len() > MAX_FIELD {
            return Err(invalid("SystemRequirements", "longer than 16 KiB"));
        }
        let res = rules.resolve(&field, &platform);
        let mut v = steps(&res);
        v["name"] = json!(name);
        v
    } else {
        let package = text("pkgname").ok_or_else(|| invalid("pkgname", "missing"))?;
        let files = state.repos.view_files(r, view, package).await?;
        if files.is_empty() {
            return Err(no_package());
        }
        let version = match text("version") {
            Some(v) => {
                if !files.iter().any(|f| f.version == v) {
                    return Err(no_package());
                }
                v.to_owned()
            }
            None => files
                .iter()
                .filter(|f| !f.yanked)
                .map(|f| f.version.as_str())
                .max_by(|a, b| compare_versions(a, b))
                .or_else(|| {
                    files
                        .iter()
                        .map(|f| f.version.as_str())
                        .max_by(|a, b| compare_versions(a, b))
                })
                .unwrap_or_default()
                .to_owned(),
        };
        let known = files
            .iter()
            .filter(|f| f.version == version)
            .find_map(requirements_of);
        let res = known
            .as_deref()
            .map(|t| rules.resolve(t, &platform))
            .unwrap_or_default();
        // Review F18: a rule may need commands and no packages.
        let requirements = if res.rules.is_empty() {
            json!([])
        } else {
            json!([{ "name": package, "requirements": steps(&res) }])
        };
        json!({
            "requirements": requirements,
            "name": package,
            "version": version,
            // A proxy lists versions it has not fetched yet: their
            // requirements are unknown until their DESCRIPTION is read.
            "description_read": known.is_some(),
        })
    };
    out["distribution"] = json!(platform.distribution);
    out["release"] = json!(platform.release);
    out["rules_version"] = json!(rules.version());
    let cache = if r.visibility == Visibility::Public {
        "no-cache"
    } else {
        "private, no-cache"
    };
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(out.to_string()))
        .unwrap_or_default())
}
