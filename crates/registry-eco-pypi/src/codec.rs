//! The PyPI upstream: a Simple API project page, read as JSON (PEP 691,
//! asked for first) or HTML (PEP 503) when the upstream only speaks that.

use crate::dist::parse_filename;
use crate::{name, version};
use registry_repo::types::{TypeError, UpstreamCodec, UpstreamEntry};
use serde::Deserialize;

/// The `Accept` of upstream reads: JSON first, HTML for older indexes.
pub const UPSTREAM_ACCEPT: &str = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01";

pub struct PypiCodec;

#[derive(Deserialize)]
struct JsonPage {
    files: Vec<JsonFile>,
}

#[derive(Deserialize)]
struct JsonFile {
    filename: String,
    url: String,
    #[serde(default)]
    hashes: std::collections::BTreeMap<String, String>,
}

/// An entry for `filename` of `package` at `url`, when it is a
/// distribution of that project with a PEP 440 version. A sha256 that is
/// announced but malformed drops the entry: it is never read as "no
/// hash", which would let the fetch through unchecked.
fn entry(
    package: &str,
    filename: &str,
    url: &str,
    sha256: Option<String>,
) -> Option<UpstreamEntry> {
    if sha256
        .as_ref()
        .is_some_and(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let d = parse_filename(filename).ok()?;
    if name::normalise(&d.name)? != package {
        return None;
    }
    let version = version::canonical(&d.version)?;
    Some(UpstreamEntry {
        version,
        filename: filename.to_owned(),
        url: url.split('#').next().unwrap_or(url).to_owned(),
        sha256,
    })
}

/// Undoes the HTML escapes an index writes in an attribute or text.
fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// `(href, text)` of every `<a …>text</a>` in an HTML page. A plain scan:
/// enough for the anchors PEP 503 requires, never a general HTML parser.
fn anchors(html: &str) -> Vec<(String, String)> {
    let lower = html.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(i) = lower[at..].find("<a") {
        let start = at + i;
        // `<a` followed by whitespace or `>` only: not `<abbr>`, `<area>`.
        if !lower[start + 2..].starts_with(|c: char| c.is_ascii_whitespace() || c == '>') {
            at = start + 2;
            continue;
        }
        let Some(tag_end) = lower[start..].find('>').map(|j| start + j) else {
            break;
        };
        let tag = &html[start..tag_end];
        let close = lower[tag_end..]
            .find("</a>")
            .map_or(html.len(), |j| tag_end + j);
        let text = html[tag_end + 1..close].trim().to_owned();
        at = close;
        let tl = tag.to_ascii_lowercase();
        // `href=` as its own attribute, never the tail of `data-href=`.
        let Some(h) = tl
            .match_indices("href=")
            .map(|(i, _)| i)
            .find(|&i| tl[..i].ends_with(|c: char| c.is_ascii_whitespace()))
        else {
            continue;
        };
        let rest = &tag[h + 5..];
        let href = match rest.chars().next() {
            Some(q @ ('"' | '\'')) => rest[1..].split(q).next().unwrap_or(""),
            _ => rest
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()
                .unwrap_or(""),
        };
        out.push((unescape(href), unescape(&text)));
    }
    out
}

impl UpstreamCodec for PypiCodec {
    fn package_url(&self, base: &str, package: &str) -> String {
        format!("{}/{package}/", base.trim_end_matches('/'))
    }

    fn parse_package(&self, package: &str, body: &[u8]) -> Result<Vec<UpstreamEntry>, TypeError> {
        let text = String::from_utf8_lossy(body);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let mut out: Vec<UpstreamEntry> = if text.trim_start().starts_with('{') {
            let page: JsonPage = serde_json::from_str(text)
                .map_err(|e| TypeError::new("pypi.bad_upstream", e.to_string()))?;
            page.files
                .into_iter()
                .filter_map(|f| {
                    let sha = f.hashes.get("sha256").map(|h| h.to_ascii_lowercase());
                    entry(package, &f.filename, &f.url, sha)
                })
                .collect()
        } else {
            anchors(text)
                .into_iter()
                .filter_map(|(href, text)| {
                    let sha = href
                        .split_once("#sha256=")
                        .map(|(_, h)| h.to_ascii_lowercase());
                    // The link text names the file (PEP 503); text that is
                    // no filename (decorated, nested) leaves the href's.
                    let filename = if parse_filename(&text).is_ok() {
                        text
                    } else {
                        href.split('#')
                            .next()
                            .and_then(|u| u.rsplit('/').next())
                            .unwrap_or("")
                            .to_owned()
                    };
                    entry(package, &filename, &href, sha)
                })
                .collect()
        };
        out.sort_by(|a, b| {
            version::order(&a.version, &b.version).then_with(|| a.filename.cmp(&b.filename))
        });
        out.dedup_by(|a, b| a.filename == b.filename);
        Ok(out)
    }

    /// PyPI publishes no ranking: `seed --from top-N` is refused for it.
    fn top_url(&self, _base: &str, _n: u32) -> Option<String> {
        None
    }

    fn parse_top(&self, _body: &[u8]) -> Result<Vec<String>, TypeError> {
        Ok(Vec::new())
    }

    fn accept(&self) -> Option<&str> {
        Some(UPSTREAM_ACCEPT)
    }

    fn version_order(&self, a: &str, b: &str) -> std::cmp::Ordering {
        version::order(a, b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_pages_parse() {
        let body = br#"{"meta":{"api-version":"1.1"},"name":"acme-utils","files":[
          {"filename":"Acme_Utils-1.0-py3-none-any.whl","url":"https://files.example/a/Acme_Utils-1.0-py3-none-any.whl","hashes":{"sha256":"AB"}},
          {"filename":"acme_utils-1.0.tar.gz","url":"../../files/acme_utils-1.0.tar.gz#sha256=x","hashes":{"sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}},
          {"filename":"acme_utils-0.9.TAR.GZ","url":"x","hashes":{}},
          {"filename":"other-1.0.tar.gz","url":"x","hashes":{}},
          {"filename":"acme_utils-0.1.exe","url":"x","hashes":{}}
        ]}"#;
        let got = PypiCodec.parse_package("acme-utils", body).unwrap();
        assert_eq!(got.len(), 1, "a malformed sha256 drops the file: {got:?}");
        assert_eq!(got[0].filename, "acme_utils-1.0.tar.gz");
        assert_eq!(got[0].url, "../../files/acme_utils-1.0.tar.gz");
        assert!(got[0].sha256.is_some());
        // A byte order mark does not turn JSON into HTML.
        let mut bom = "\u{feff}".as_bytes().to_vec();
        bom.extend_from_slice(body);
        assert_eq!(PypiCodec.parse_package("acme-utils", &bom).unwrap(), got);
    }

    #[test]
    fn html_anchors_are_read_by_their_own_tag_and_attribute() {
        let body = b"<html><body><abbr title=x>note</abbr>\n<a data-href=\"https://evil/acme-1.0.tar.gz\" href=\"https://f/acme-1.0.tar.gz\">acme-1.0.tar.gz</a>\n<a href=\"https://f/acme-2.0.tar.gz\"><span>acme 2.0</span></a></body></html>";
        let got = PypiCodec.parse_package("acme", body).unwrap();
        let urls: Vec<&str> = got.iter().map(|e| e.url.as_str()).collect();
        assert_eq!(
            urls,
            ["https://f/acme-1.0.tar.gz", "https://f/acme-2.0.tar.gz"]
        );
    }

    #[test]
    fn html_pages_parse() {
        let body = b"<!DOCTYPE html><html><body>\n<a href=\"https://f.example/acme_utils-1.0.tar.gz#sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\" data-requires-python=\"&gt;=3.8\">acme_utils-1.0.tar.gz</a><br/>\n<A HREF='../x/acme_utils-2.0rc1-py3-none-any.whl'>acme_utils-2.0rc1-py3-none-any.whl</A>\n</body></html>";
        let got = PypiCodec.parse_package("acme-utils", body).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].version, "1.0");
        assert_eq!(got[0].url, "https://f.example/acme_utils-1.0.tar.gz");
        assert_eq!(got[1].version, "2.0rc1");
        assert_eq!(
            PypiCodec.package_url("https://pypi.org/simple/", "acme-utils"),
            "https://pypi.org/simple/acme-utils/"
        );
    }
}
