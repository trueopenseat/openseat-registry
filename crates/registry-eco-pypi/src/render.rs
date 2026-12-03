//! The Simple API documents (PEP 503 HTML, PEP 691 JSON) at API version
//! 1.4: hashes, `requires-python`, core-metadata (PEP 658/714), yank,
//! size and upload time (PEP 700), project status (PEP 792). Each is a
//! pre-rendered variant of its document (AD-13): the JSON and the HTML
//! never vary by caller, only by `Accept`.

use crate::version;
use registry_repo::types::{Doc, MemberFileView, RenderCtx};
use serde_json::{Value, json};

pub const API_VERSION: &str = "1.4";
pub const JSON_TYPE: &str = "application/vnd.pypi.simple.v1+json";
pub const HTML_TYPE: &str = "application/vnd.pypi.simple.v1+html";
/// The media type the HTML variant is stored and served with: PEP 691
/// makes `text/html` its alias, and every client reads it.
pub const HTML_SERVED_TYPE: &str = "text/html; charset=utf-8";
pub const VARIANT_JSON: &str = "json";
pub const VARIANT_HTML: &str = "html";

pub fn root_key() -> String {
    "simple/".to_owned()
}

pub fn package_key(package: &str) -> String {
    format!("simple/{package}/")
}

/// HTML-escapes text for an attribute value or element content.
pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

/// Percent-encodes a path segment (filenames may hold `+` or `!`).
fn segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `YYYY-MM-DDThh:mm:ss.ffffffZ` (PEP 700) of ms since the epoch.
pub fn upload_time(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let micros = ms.rem_euclid(1000) * 1000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// What the render reads of one file.
struct FileRow<'a> {
    f: &'a MemberFileView,
    url: String,
    sha256: Option<String>,
    requires_python: Option<&'a str>,
    core_metadata: Option<String>,
}

fn rows<'a>(ctx: &RenderCtx, package: &str, files: &'a [MemberFileView]) -> Vec<FileRow<'a>> {
    let mut sorted: Vec<&MemberFileView> = files.iter().collect();
    sorted.sort_by(|a, b| {
        version::order(&a.version, &b.version).then_with(|| a.filename.cmp(&b.filename))
    });
    sorted
        .into_iter()
        .map(|f| FileRow {
            f,
            url: format!(
                "{}/files/{}/{}/{}",
                ctx.base_path,
                segment(package),
                segment(&f.version),
                segment(&f.filename)
            ),
            sha256: f.digest.map(|d| d.hex()),
            requires_python: f.facts["extra"]["requires_python"]
                .as_str()
                .filter(|s| !s.is_empty()),
            core_metadata: f.facts["sidecars"][crate::METADATA_SUFFIX]["digest"]
                .as_str()
                .map(|d| d.strip_prefix("sha256:").unwrap_or(d).to_owned()),
        })
        .collect()
}

fn versions(files: &[MemberFileView]) -> Vec<String> {
    let mut v: Vec<String> = files.iter().map(|f| f.version.clone()).collect();
    v.sort_by(|a, b| version::order(a, b));
    // One entry per PEP 440 version (`1.0` and `1.0.0` are one).
    v.dedup_by(|a, b| {
        a == b
            || version::Version::parse(a)
                .zip(version::Version::parse(b))
                .is_some_and(|(x, y)| x == y)
    });
    v
}

/// The project page's two variants.
pub fn package(ctx: &RenderCtx, package: &str, files: &[MemberFileView]) -> Vec<Doc> {
    let rows = rows(ctx, package, files);
    let key = package_key(package);
    // JSON (PEP 691, 700, 714, 792).
    let jfiles: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut o = json!({
                "filename": r.f.filename,
                "url": r.url,
                "hashes": r.sha256.as_ref().map_or(json!({}), |h| json!({ "sha256": h })),
                "size": r.f.size,
                "yanked": match (&r.f.yank_reason, r.f.yanked) {
                    (Some(reason), true) => json!(reason),
                    (None, true) => json!(true),
                    _ => json!(false),
                },
            });
            if let Some(rp) = r.requires_python {
                o["requires-python"] = json!(rp);
            }
            if let Some(h) = &r.core_metadata {
                o["core-metadata"] = json!({ "sha256": h });
                o["dist-info-metadata"] = json!({ "sha256": h });
            }
            if let Some(at) = r.f.uploaded_at {
                o["upload-time"] = json!(upload_time(at));
            }
            o
        })
        .collect();
    let body = json!({
        "meta": { "api-version": API_VERSION },
        "name": package,
        "project-status": { "status": "active" },
        "files": jfiles,
        "versions": versions(files),
    });
    // HTML (PEP 503, 592, 658, 714, 792).
    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html>\n  <head>\n");
    html.push_str(&format!(
        "    <meta name=\"pypi:repository-version\" content=\"{API_VERSION}\">\n"
    ));
    html.push_str("    <meta name=\"pypi:project-status\" content=\"active\">\n");
    html.push_str(&format!(
        "    <title>Links for {0}</title>\n  </head>\n  <body>\n    <h1>Links for {0}</h1>\n",
        escape(package)
    ));
    for r in &rows {
        let mut href = r.url.clone();
        if let Some(h) = &r.sha256 {
            href.push_str(&format!("#sha256={h}"));
        }
        let mut attrs = format!("href=\"{}\"", escape(&href));
        if let Some(rp) = r.requires_python {
            attrs.push_str(&format!(" data-requires-python=\"{}\"", escape(rp)));
        }
        if let Some(h) = &r.core_metadata {
            attrs.push_str(&format!(
                " data-core-metadata=\"sha256={h}\" data-dist-info-metadata=\"sha256={h}\""
            ));
        }
        if r.f.yanked {
            attrs.push_str(&format!(
                " data-yanked=\"{}\"",
                escape(r.f.yank_reason.as_deref().unwrap_or(""))
            ));
        }
        html.push_str(&format!(
            "    <a {attrs}>{}</a><br />\n",
            escape(&r.f.filename)
        ));
    }
    html.push_str("  </body>\n</html>\n");
    vec![
        Doc {
            key: key.clone(),
            variant: VARIANT_JSON.to_owned(),
            media_type: JSON_TYPE.to_owned(),
            bytes: serde_json::to_vec(&body).unwrap_or_default(),
        },
        Doc {
            key,
            variant: VARIANT_HTML.to_owned(),
            media_type: HTML_SERVED_TYPE.to_owned(),
            bytes: html.into_bytes(),
        },
    ]
}

/// The project list's two variants.
pub fn root(ctx: &RenderCtx, packages: &[String]) -> Vec<Doc> {
    let body = json!({
        "meta": { "api-version": API_VERSION },
        "projects": packages.iter().map(|p| json!({ "name": p })).collect::<Vec<_>>(),
    });
    let mut html = String::new();
    html.push_str("<!DOCTYPE html>\n<html>\n  <head>\n");
    html.push_str(&format!(
        "    <meta name=\"pypi:repository-version\" content=\"{API_VERSION}\">\n"
    ));
    html.push_str("    <title>Simple index</title>\n  </head>\n  <body>\n");
    for p in packages {
        html.push_str(&format!(
            "    <a href=\"{}\">{}</a><br />\n",
            escape(&format!("{}/simple/{}/", ctx.base_path, segment(p))),
            escape(p)
        ));
    }
    html.push_str("  </body>\n</html>\n");
    vec![
        Doc {
            key: root_key(),
            variant: VARIANT_JSON.to_owned(),
            media_type: JSON_TYPE.to_owned(),
            bytes: serde_json::to_vec(&body).unwrap_or_default(),
        },
        Doc {
            key: root_key(),
            variant: VARIANT_HTML.to_owned(),
            media_type: HTML_SERVED_TYPE.to_owned(),
            bytes: html.into_bytes(),
        },
    ]
}

/// The variant a request's `Accept` selects, `None` for none it can take.
/// The media range that matches a variant most specifically gives its
/// quality; the highest quality wins; on a tie JSON wins when a range named
/// it (PEP 691 prefers JSON), else HTML (no `Accept`, or only `*/*`, reads
/// as a browser or a legacy client).
pub fn negotiate(accept: Option<&str>) -> Option<&'static str> {
    let Some(accept) = accept.map(str::trim).filter(|a| !a.is_empty()) else {
        return Some(VARIANT_HTML);
    };
    // (quality, specificity) per variant; specificity 2 exact, 1 type/*, 0 */*.
    let mut best: [(Option<(u8, f32)>, &str); 2] = [(None, VARIANT_JSON), (None, VARIANT_HTML)];
    for range in accept.split(',') {
        let mut parts = range.split(';');
        let mt = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = 1.0f32;
        for p in parts {
            if let Some((k, v)) = p.split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
            {
                // RFC 9110 qvalues are 0 to 1; anything else reads as 0.
                q = v
                    .trim()
                    .parse::<f32>()
                    .ok()
                    .filter(|q| (0.0..=1.0).contains(q))
                    .unwrap_or(0.0);
            }
        }
        let matches: [Option<u8>; 2] = match mt.as_str() {
            "application/vnd.pypi.simple.v1+json" | "application/vnd.pypi.simple.latest+json" => {
                [Some(2), None]
            }
            "application/vnd.pypi.simple.v1+html"
            | "application/vnd.pypi.simple.latest+html"
            | "text/html" => [None, Some(2)],
            "application/*" => [Some(1), Some(1)],
            "text/*" => [None, Some(1)],
            "*/*" => [Some(0), Some(0)],
            _ => [None, None],
        };
        for (slot, m) in best.iter_mut().zip(matches) {
            // The most specific range gives the quality; among equally
            // specific ones, the highest.
            if let Some(spec) = m
                && slot
                    .0
                    .is_none_or(|(s, sq)| spec > s || (spec == s && q > sq))
            {
                slot.0 = Some((spec, q));
            }
        }
    }
    let q = |i: usize| best[i].0.map_or(0.0, |(_, q)| q);
    let (jq, hq) = (q(0), q(1));
    if jq <= 0.0 && hq <= 0.0 {
        return None;
    }
    let json_named = best[0].0.is_some_and(|(s, _)| s > 0);
    if jq > hq || (jq == hq && json_named) {
        Some(VARIANT_JSON)
    } else {
        Some(VARIANT_HTML)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::Digest;

    fn ctx() -> RenderCtx {
        RenderCtx {
            base_path: "/default/py".into(),
            public_url: "http://r".into(),
        }
    }

    fn file(version: &str, filename: &str, yanked: Option<Option<&str>>) -> MemberFileView {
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
            yank_reason: yanked.flatten().map(str::to_owned),
        }
    }

    #[test]
    fn accept_negotiates() {
        let pip = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01";
        assert_eq!(negotiate(Some(pip)), Some(VARIANT_JSON));
        assert_eq!(negotiate(Some("text/html")), Some(VARIANT_HTML));
        assert_eq!(negotiate(None), Some(VARIANT_HTML));
        assert_eq!(negotiate(Some("")), Some(VARIANT_HTML));
        assert_eq!(negotiate(Some("*/*")), Some(VARIANT_HTML));
        assert_eq!(negotiate(Some("application/xml")), None);
        assert_eq!(negotiate(Some("application/json")), None);
        assert_eq!(
            negotiate(Some("application/vnd.pypi.simple.latest+json")),
            Some(VARIANT_JSON)
        );
        assert_eq!(
            negotiate(Some("text/html, application/vnd.pypi.simple.v1+json")),
            Some(VARIANT_JSON),
            "a tie goes to JSON"
        );
        assert_eq!(
            negotiate(Some("application/vnd.pypi.simple.v1+json;q=0, */*")),
            Some(VARIANT_HTML),
            "q=0 refuses JSON however */* reads"
        );
        assert_eq!(negotiate(Some("text/html;q=0")), None);
        assert_eq!(
            negotiate(Some(
                "text/html;q=0.1, application/vnd.pypi.simple.v1+html, application/vnd.pypi.simple.v1+json;q=0.5"
            )),
            Some(VARIANT_HTML),
            "the highest q among equally specific ranges"
        );
        for bad in ["NaN", "5", "-1", "x"] {
            assert_eq!(
                negotiate(Some(&format!(
                    "application/vnd.pypi.simple.v1+json;q={bad}, text/html;q=0.5"
                ))),
                Some(VARIANT_HTML),
                "q={bad} reads as 0"
            );
        }
    }

    #[test]
    fn equal_versions_are_listed_once() {
        let docs = package(
            &ctx(),
            "acme",
            &[
                file("1.0", "acme-1.0.tar.gz", None),
                file("1.0.0", "acme-1.0.0-py3-none-any.whl", None),
            ],
        );
        let j: Value = serde_json::from_slice(&docs[0].bytes).unwrap();
        assert_eq!(j["versions"], json!(["1.0"]));
    }

    #[test]
    fn project_pages_carry_what_installers_read() {
        let docs = package(
            &ctx(),
            "acme-utils",
            &[
                file(
                    "1.0",
                    "acme_utils-1.0-py3-none-any.whl",
                    Some(Some("broken <build>")),
                ),
                file("1.0", "acme_utils-1.0.tar.gz", None),
                file("0.9", "acme_utils-0.9.tar.gz", Some(None)),
            ],
        );
        assert_eq!(docs.len(), 2);
        let j: Value = serde_json::from_slice(&docs[0].bytes).unwrap();
        assert_eq!(docs[0].variant, "json");
        assert_eq!(docs[0].media_type, JSON_TYPE);
        assert_eq!(j["meta"]["api-version"], "1.4");
        assert_eq!(j["project-status"]["status"], "active");
        assert_eq!(j["versions"], json!(["0.9", "1.0"]));
        let f = &j["files"][1];
        assert_eq!(f["filename"], "acme_utils-1.0-py3-none-any.whl");
        assert_eq!(
            f["url"],
            "/default/py/files/acme-utils/1.0/acme_utils-1.0-py3-none-any.whl"
        );
        assert_eq!(f["hashes"]["sha256"], "01".repeat(32));
        assert_eq!(f["requires-python"], ">=3.8");
        assert_eq!(f["core-metadata"]["sha256"], "ab".repeat(32));
        assert_eq!(f["yanked"], "broken <build>");
        assert_eq!(f["size"], 42);
        assert_eq!(f["upload-time"], "2025-12-03T00:00:00.123000Z");
        assert_eq!(j["files"][0]["yanked"], true);
        assert_eq!(j["files"][2]["yanked"], false);
        let h = String::from_utf8(docs[1].bytes.clone()).unwrap();
        assert!(h.starts_with("<!DOCTYPE html>"));
        assert!(h.contains("<meta name=\"pypi:repository-version\" content=\"1.4\">"));
        assert!(h.contains("data-requires-python=\"&gt;=3.8\""));
        assert!(h.contains("data-yanked=\"broken &lt;build&gt;\""));
        assert!(h.contains(&format!("#sha256={}", "01".repeat(32))));
        assert!(h.contains(&format!(
            "data-core-metadata=\"sha256={}\"",
            "ab".repeat(32)
        )));
    }

    #[test]
    fn roots_list_projects() {
        let docs = root(&ctx(), &["acme-utils".into()]);
        let j: Value = serde_json::from_slice(&docs[0].bytes).unwrap();
        assert_eq!(j["projects"], json!([{ "name": "acme-utils" }]));
        let h = String::from_utf8(docs[1].bytes.clone()).unwrap();
        assert!(h.contains("<a href=\"/default/py/simple/acme-utils/\">acme-utils</a>"));
    }

    #[test]
    fn upload_times_are_utc_iso() {
        assert_eq!(upload_time(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(upload_time(951_782_400_000), "2000-02-29T00:00:00.000000Z");
    }
}
