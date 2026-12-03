//! The CRAN upstream protocol (story 5.1): a repository's whole index at
//! `src/contrib/PACKAGES.gz`, each package's older versions listed under
//! `src/contrib/Archive/<package>/`. The host does the HTTP.

use crate::dcf;
use crate::{compare_r_versions, is_name, is_version, source_filename};
use registry_repo::types::{TypeError, UpstreamCodec, UpstreamEntry, UpstreamIndex};
use serde_json::{Map, Value};
use std::io::Read;

/// The largest index read once inflated: CRAN's own is about 15 MiB.
const MAX_INDEX: u64 = 256 << 20;

/// The CRAN upstream codec.
pub struct CranCodec;

fn bad(message: impl Into<String>) -> TypeError {
    TypeError::new("cran.bad_upstream", message)
}

/// The text of an index document: gunzipped when it is gzip.
fn index_text(body: &[u8]) -> Result<String, TypeError> {
    let bytes = if body.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        flate2::read::MultiGzDecoder::new(body)
            .take(MAX_INDEX + 1)
            .read_to_end(&mut out)
            .map_err(|e| bad(format!("the index is not gzip: {e}")))?;
        if out.len() as u64 > MAX_INDEX {
            return Err(bad("the index is too large"));
        }
        out
    } else {
        body.to_vec()
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// One stanza as an upstream entry, its meta the stanza's fields.
fn entry(p: &dcf::Paragraph) -> Option<(String, UpstreamEntry)> {
    let name = p.get("Package")?.trim();
    let version = p.get("Version")?.trim();
    if !is_name(name) || !is_version(version) {
        return None;
    }
    let filename = source_filename(name, version);
    let url = match p.get("Path").map(|s| s.trim().trim_end_matches('/')) {
        Some(path) if !path.is_empty() && !path.contains("..") => format!("{path}/{filename}"),
        _ => filename.clone(),
    };
    let meta: Map<String, Value> = p
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(dcf::one_line(v))))
        .collect();
    let sha256 = p
        .get("SHA256")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
    Some((
        name.to_owned(),
        UpstreamEntry {
            version: version.to_owned(),
            filename,
            url,
            sha256,
            meta: Value::Object(meta),
        },
    ))
}

/// The `{package}_{version}.tar.gz` links of an `Archive/<package>/`
/// listing (an HTTP server's directory index).
fn archive_links(package: &str, html: &str) -> Vec<UpstreamEntry> {
    let prefix = format!("{package}_");
    let mut out: Vec<UpstreamEntry> = Vec::new();
    for chunk in html.split("href=").skip(1) {
        let chunk = chunk.trim_start();
        let quote = match chunk.chars().next() {
            Some(q @ ('"' | '\'')) => q,
            _ => continue,
        };
        let Some(href) = chunk[1..].split(quote).next() else {
            continue;
        };
        let file = href.rsplit('/').next().unwrap_or(href);
        let Some(version) = file
            .strip_prefix(&prefix)
            .and_then(|v| v.strip_suffix(".tar.gz"))
        else {
            continue;
        };
        if !is_version(version) || out.iter().any(|e| e.version == version) {
            continue;
        }
        out.push(UpstreamEntry {
            version: version.to_owned(),
            filename: file.to_owned(),
            url: file.to_owned(),
            sha256: None,
            meta: Value::Null,
        });
    }
    out
}

impl UpstreamCodec for CranCodec {
    fn package_url(&self, base: &str, _package: &str) -> String {
        format!("{}/src/contrib/PACKAGES.gz", base.trim_end_matches('/'))
    }

    fn package_urls(&self, base: &str, package: &str) -> Vec<String> {
        vec![
            self.package_url(base, package),
            format!(
                "{}/src/contrib/Archive/{package}/",
                base.trim_end_matches('/')
            ),
        ]
    }

    fn parse_package(&self, package: &str, body: &[u8]) -> Result<Vec<UpstreamEntry>, TypeError> {
        let text = index_text(body)?;
        let mut out: Vec<UpstreamEntry> = if text.trim_start().starts_with('<') {
            archive_links(package, &text)
        } else {
            dcf::parse(&text)
                .map_err(|e| bad(format!("index line {}: {}", e.line, e.problem)))?
                .iter()
                .filter_map(entry)
                .filter(|(n, _)| n == package)
                .map(|(_, e)| e)
                .collect()
        };
        out.sort_by(|a, b| compare_r_versions(&a.version, &b.version));
        Ok(out)
    }

    fn top_url(&self, _base: &str, _n: u32) -> Option<String> {
        None
    }

    fn parse_top(&self, _body: &[u8]) -> Result<Vec<String>, TypeError> {
        Err(bad("a CRAN upstream has no top list"))
    }

    fn version_order(&self, a: &str, b: &str) -> std::cmp::Ordering {
        compare_r_versions(a, b)
    }

    fn index_url(&self, base: &str) -> Option<String> {
        Some(self.package_url(base, ""))
    }

    fn parse_index(&self, body: &[u8]) -> Result<UpstreamIndex, TypeError> {
        let text = index_text(body)?;
        let mut out = UpstreamIndex::new();
        for p in
            dcf::parse(&text).map_err(|e| bad(format!("index line {}: {}", e.line, e.problem)))?
        {
            if let Some((name, e)) = entry(&p) {
                let files = out.entry(name).or_default();
                if !files.iter().any(|f| f.filename == e.filename) {
                    files.push(e);
                }
            }
        }
        Ok(out)
    }

    /// A version the index no longer lists stays downloadable under
    /// `Archive/` (CRAN moves superseded and removed versions there):
    /// one known at its index location moves to its Archive URL, one known
    /// there already stays.
    fn sync_merge(
        &self,
        base: &str,
        package: &str,
        current: Vec<UpstreamEntry>,
        known: Vec<UpstreamEntry>,
    ) -> Vec<UpstreamEntry> {
        let base = base.trim_end_matches('/');
        let archive = format!("{base}/src/contrib/Archive/{package}/");
        let mut out = current;
        for mut k in known {
            if out
                .iter()
                .any(|c| c.version == k.version && c.filename == k.filename)
            {
                continue;
            }
            if !k.url.starts_with(&archive) {
                k.url = format!("{archive}{}", k.filename);
                k.sha256 = None;
            }
            out.push(k);
        }
        out.sort_by(|a, b| compare_r_versions(&a.version, &b.version));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = "Package: praise\nVersion: 1.0.0\nLicense: MIT + file LICENSE\nMD5sum: 9318724cec0454884b5f762bee2da6a1\nNeedsCompilation: no\n\nPackage: R6\nVersion: 2.5.1\nDepends: R (>= 3.0)\nMD5sum: 470851b6d5d0ac559e9d01bb352b4021\n\nPackage: Old\nVersion: 0.1\nPath: Older\n\nPackage: bad name\nVersion: 1\n";

    fn gz(text: &str) -> Vec<u8> {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(text.as_bytes()).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn the_index_lists_every_package_gzipped_or_not() {
        for body in [INDEX.as_bytes().to_vec(), gz(INDEX)] {
            let idx = CranCodec.parse_index(&body).unwrap();
            assert_eq!(idx.keys().collect::<Vec<_>>(), ["Old", "R6", "praise"]);
            let p = &idx["praise"][0];
            assert_eq!(p.filename, "praise_1.0.0.tar.gz");
            assert_eq!(p.url, "praise_1.0.0.tar.gz");
            assert_eq!(p.meta["MD5sum"], "9318724cec0454884b5f762bee2da6a1");
            assert_eq!(idx["Old"][0].url, "Older/Old_0.1.tar.gz");
        }
        let one = CranCodec.parse_package("R6", &gz(INDEX)).unwrap();
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].meta["Depends"], "R (>= 3.0)");
        assert!(CranCodec.parse_index(b"not: a\n  \nbroken line\n").is_err());
    }

    #[test]
    fn archive_listings_give_older_versions() {
        let html = r#"<html><body><a href="?C=N;O=D">Name</a>
<a href="praise_0.9.tar.gz">praise_0.9.tar.gz</a> 2015
<a href='praise_1.0.0.tar.gz'>x</a>
<a href="praiseworthy_1.0.tar.gz">other</a>
<a href="/src/contrib/Archive/praise/praise_0.8-1.tar.gz">abs</a></body></html>"#;
        let got = CranCodec.parse_package("praise", html.as_bytes()).unwrap();
        let v: Vec<&str> = got.iter().map(|e| e.version.as_str()).collect();
        assert_eq!(v, ["0.8-1", "0.9", "1.0.0"]);
        assert_eq!(
            CranCodec.package_urls("https://cran.example/", "praise"),
            [
                "https://cran.example/src/contrib/PACKAGES.gz",
                "https://cran.example/src/contrib/Archive/praise/"
            ]
        );
    }

    #[test]
    fn a_superseded_version_moves_to_the_archive() {
        let base = "https://cran.example";
        let e = |v: &str, url: &str| UpstreamEntry {
            version: v.into(),
            filename: format!("praise_{v}.tar.gz"),
            url: url.into(),
            sha256: None,
            meta: Value::Null,
        };
        let known = vec![
            e(
                "0.9",
                "https://cran.example/src/contrib/Archive/praise/praise_0.9.tar.gz",
            ),
            e(
                "1.0.0",
                "https://cran.example/src/contrib/praise_1.0.0.tar.gz",
            ),
        ];
        let current = vec![e(
            "1.1.0",
            "https://cran.example/src/contrib/praise_1.1.0.tar.gz",
        )];
        let got = CranCodec.sync_merge(base, "praise", current, known);
        let urls: Vec<&str> = got.iter().map(|e| e.url.as_str()).collect();
        assert_eq!(
            urls,
            [
                "https://cran.example/src/contrib/Archive/praise/praise_0.9.tar.gz",
                "https://cran.example/src/contrib/Archive/praise/praise_1.0.0.tar.gz",
                "https://cran.example/src/contrib/praise_1.1.0.tar.gz",
            ]
        );
    }
}
