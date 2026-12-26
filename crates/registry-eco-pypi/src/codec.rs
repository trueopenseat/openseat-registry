//! The PyPI upstream: a Simple API project page, read as JSON (PEP 691,
//! asked for first) or HTML (PEP 503) when the upstream only speaks that.

use crate::dist::parse_filename;
use crate::{name, version};
use registry_repo::types::{TypeError, UpstreamCodec, UpstreamEntry};
use registry_repo::weight;
use serde::Deserialize;

/// The `Accept` of upstream reads: JSON first, HTML for older indexes.
pub const UPSTREAM_ACCEPT: &str = "application/vnd.pypi.simple.v1+json, application/vnd.pypi.simple.v1+html;q=0.2, text/html;q=0.01";

/// The largest project page read: `ddtrace` has 48,000 files in 31 MB of
/// JSON (December 2026).
pub const MAX_PAGE: u64 = 96 << 20;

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
    /// PEP 592 / 691: `false`, `true` or the reason.
    #[serde(default)]
    yanked: Option<serde_json::Value>,
    #[serde(default, rename = "requires-python")]
    requires_python: Option<String>,
    /// PEP 700.
    #[serde(default)]
    size: Option<u64>,
    #[serde(default, rename = "upload-time")]
    upload_time: Option<String>,
}

/// What a page says of a file besides its name, URL and digest.
#[derive(Default)]
struct Said {
    yanked: Option<String>,
    requires_python: Option<String>,
    size: Option<u64>,
    upload_time: Option<registry_types::Millis>,
}

/// A PEP 700 `upload-time`: `yyyy-mm-ddThh:mm:ss[.ffffff]Z`, in ms.
fn upload_time(t: &str) -> Option<registry_types::Millis> {
    let t = t.strip_suffix('Z')?;
    let (date, time) = t.split_once('T')?;
    let day = registry_types::time::parse_utc_date(date)?;
    let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
    let mut it = hms.split(':').map(|p| {
        (p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<i64>().ok())
            .flatten()
    });
    let (h, m, s) = (it.next()??, it.next()??, it.next()??);
    if it.next().is_some() || h > 23 || m > 59 || s > 60 {
        return None;
    }
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let ms = format!("{frac:0<3}")[..3].parse::<i64>().ok()?;
    Some(day + ((h * 60 + m) * 60 + s) * 1000 + ms)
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
    said: Said,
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
    let parsed = version::Version::parse(&d.version)?;
    Some(UpstreamEntry {
        version: parsed.canonical(),
        filename: filename.to_owned(),
        url: url.split('#').next().unwrap_or(url).to_owned(),
        sha256,
        size: said.size,
        yanked: said.yanked,
        upload_time: said.upload_time,
        prerelease: parsed.is_prerelease(),
        facts_extra: said
            .requires_python
            .filter(|r| !r.trim().is_empty())
            .map(|r| ("requires_python".to_owned(), r))
            .into_iter()
            .collect(),
        meta: serde_json::Value::Null,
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

/// The value of attribute `name` of a start tag, unescaped: `Some("")`
/// for one given without a value. Only an attribute of its own (after
/// whitespace), never the tail of a longer name (`data-href=`).
fn attr(tag: &str, name: &str) -> Option<String> {
    let tl = tag.to_ascii_lowercase();
    let at = tl.match_indices(name).map(|(i, _)| i).find(|&i| {
        tl[..i].ends_with(|c: char| c.is_ascii_whitespace())
            && !tl[i + name.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-')
    })?;
    let rest = tag[at + name.len()..].trim_start();
    let Some(rest) = rest.strip_prefix('=') else {
        return Some(String::new());
    };
    let rest = rest.trim_start();
    let v = match rest.chars().next() {
        Some(q @ ('"' | '\'')) => rest[1..].split(q).next().unwrap_or(""),
        _ => rest
            .split(|c: char| c.is_whitespace() || c == '>')
            .next()
            .unwrap_or(""),
    };
    Some(unescape(v))
}

/// How many links an HTML page has at most.
fn links(html: &str) -> usize {
    html.matches("<a").count() + html.matches("<A").count()
}

/// `(tag, text)` of every `<a …>text</a>` in an HTML page. A plain scan:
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
        out.push((tag.to_owned(), unescape(&text)));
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
            if !weight::json_fits(text.as_bytes()) {
                return Err(TypeError::new(
                    "pypi.bad_upstream",
                    "the page holds too many values for its size (`[limits] max_parsed_doc`)",
                ));
            }
            let page: JsonPage = serde_json::from_str(text)
                .map_err(|e| TypeError::new("pypi.bad_upstream", e.to_string()))?;
            page.files
                .into_iter()
                .filter_map(|f| {
                    let sha = f.hashes.get("sha256").map(|h| h.to_ascii_lowercase());
                    let said = Said {
                        yanked: match f.yanked {
                            Some(serde_json::Value::Bool(true)) => Some(String::new()),
                            Some(serde_json::Value::String(r)) => Some(r),
                            _ => None,
                        },
                        requires_python: f.requires_python,
                        size: f.size,
                        upload_time: f.upload_time.as_deref().and_then(upload_time),
                    };
                    entry(package, &f.filename, &f.url, sha, said)
                })
                .collect()
        } else {
            if !weight::html_fits(text, links(text)) {
                return Err(TypeError::new(
                    "pypi.bad_upstream",
                    "the page has too many links for its size (`[limits] max_parsed_doc`)",
                ));
            }
            anchors(text)
                .into_iter()
                .filter_map(|(tag, text)| {
                    let href = attr(&tag, "href")?;
                    let said = Said {
                        yanked: attr(&tag, "data-yanked"),
                        requires_python: attr(&tag, "data-requires-python"),
                        ..Said::default()
                    };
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
                    entry(package, &filename, &href, sha, said)
                })
                .collect()
        };
        out.sort_by(|a, b| {
            version::order(&a.version, &b.version).then_with(|| a.filename.cmp(&b.filename))
        });
        out.dedup_by(|a, b| a.filename == b.filename);
        Ok(out)
    }

    /// The members named `filename`, or the links: an HTML page is little
    /// but links.
    fn count_files(&self, body: &[u8]) -> usize {
        let text = String::from_utf8_lossy(body);
        let start = text.trim_start_matches('\u{feff}').trim_start();
        if start.starts_with('{') {
            text.matches("\"filename\"").count()
        } else {
            links(&text)
        }
    }

    fn max_doc(&self) -> Option<u64> {
        Some(MAX_PAGE)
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
    fn files_are_counted_without_parsing_the_page() {
        let json = br#" {"files":[{"filename":"a-1.0.tar.gz","url":"\"filename\""},{"url":"filename/b","filename" : "b"}]}"#;
        assert_eq!(PypiCodec.count_files(json), 2);
        let mut bom = "\u{feff}".as_bytes().to_vec();
        bom.extend_from_slice(json);
        assert_eq!(PypiCodec.count_files(&bom), 2);
        let html = b"<html><a href=a-1.0.tar.gz>a</a><A href=b>\"filename\"</A></html>";
        assert_eq!(PypiCodec.count_files(html), 2);
        assert_eq!(PypiCodec.count_files(b"\xff{"), 0);
    }

    /// F4, F20, F28: what a page says of a file besides its digest.
    #[test]
    fn yanks_sizes_times_and_requirements_are_read() {
        let body = br#"{"meta":{"api-version":"1.1"},"name":"acme","files":[
          {"filename":"acme-1.0.tar.gz","url":"a","hashes":{},"yanked":"broken","requires-python":">=3.8","size":42,"upload-time":"2025-12-03T01:02:03.456789Z"},
          {"filename":"acme-1.1.tar.gz","url":"b","hashes":{},"yanked":true,"upload-time":"2025-12-03T01:02:03Z"},
          {"filename":"acme-2.0rc1.tar.gz","url":"c","hashes":{},"yanked":false,"upload-time":"bad"},
          {"filename":"acme-2.0.dev1.tar.gz","url":"d","hashes":{}}
        ]}"#;
        let got = PypiCodec.parse_package("acme", body).unwrap();
        let day = registry_types::time::parse_utc_date("2025-12-03").unwrap();
        assert_eq!(got[0].yanked.as_deref(), Some("broken"));
        assert_eq!(got[0].size, Some(42));
        assert_eq!(got[0].upload_time, Some(day + 3_723_456));
        assert_eq!(got[0].facts_extra["requires_python"], ">=3.8");
        assert!(!got[0].prerelease);
        assert_eq!(got[1].yanked.as_deref(), Some(""));
        assert_eq!(got[1].upload_time, Some(day + 3_723_000));
        assert_eq!((got[2].yanked.as_deref(), got[2].upload_time), (None, None));
        assert!(got[2].prerelease && got[3].prerelease);
        let html = b"<a href=\"/f/acme-1.0.tar.gz\" data-yanked=\"bad &lt;build&gt;\" data-requires-python=\"&gt;=3.9\">acme-1.0.tar.gz</a>\n<a href=/f/acme-1.1.tar.gz data-yanked>acme-1.1.tar.gz</a>\n<a data-yanked-not=\"x\" href=/f/acme-1.2.tar.gz>acme-1.2.tar.gz</a>";
        let got = PypiCodec.parse_package("acme", html).unwrap();
        assert_eq!(got[0].yanked.as_deref(), Some("bad <build>"));
        assert_eq!(got[0].facts_extra["requires_python"], ">=3.9");
        assert_eq!(got[1].yanked.as_deref(), Some(""));
        assert_eq!(got[2].yanked, None);
        for bad in [
            "2025-12-03T25:00:00Z",
            "2025-12-03 01:02:03Z",
            "2025-12-03T01:02:03",
            "2025-12-03T1:02:03Z",
        ] {
            assert_eq!(upload_time(bad), None, "{bad}");
        }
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
