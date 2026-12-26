//! The CRAN upstream protocol (story 5.1): a repository's whole index at
//! `src/contrib/PACKAGES.gz`, each package's older versions listed under
//! `src/contrib/Archive/<package>/`. The host does the HTTP.

use crate::dcf;
use crate::{compare_r_versions, is_name, is_version, source_filename};
use registry_repo::types::{
    FetchCheck, FetchRefusal, TypeError, UpstreamCodec, UpstreamEntry, UpstreamIndex,
};
use registry_repo::weight;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::io::Read;

/// The largest index read once inflated: CRAN's own is about 15 MiB. The
/// inflated text, its copy and the parsed paragraphs are all held at once,
/// so a small gzip bomb must not reach far past that.
const MAX_INDEX: u64 = 64 << 20;

/// The CRAN upstream codec.
pub struct CranCodec;

fn bad(message: impl Into<String>) -> TypeError {
    TypeError::new("cran.bad_upstream", message)
}

/// The text of an index document: gunzipped when it is gzip.
fn index_text(body: &[u8]) -> Result<String, TypeError> {
    index_text_within(body, MAX_INDEX)
}

/// [`index_text`] within `limit` bytes of text (story 5.2 review F2: a
/// Bioconductor release's trees share one [`MAX_INDEX`]).
fn index_text_within(body: &[u8], limit: u64) -> Result<String, TypeError> {
    let bytes = if body.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        flate2::read::MultiGzDecoder::new(body)
            .take(limit + 1)
            .read_to_end(&mut out)
            .map_err(|e| bad(format!("the index is not gzip: {e}")))?;
        if out.len() as u64 > limit {
            return Err(bad("the index is too large"));
        }
        out
    } else {
        if body.len() as u64 > limit {
            return Err(bad("the index is too large"));
        }
        body.to_vec()
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

impl CranCodec {
    /// The index's text bound to `limit` bytes; [`MAX_INDEX`] for CRAN's
    /// one index, a share of it for one of several (story 5.2 review F2).
    pub(crate) fn parse_index_within(
        &self,
        body: &[u8],
        limit: u64,
    ) -> Result<UpstreamIndex, TypeError> {
        let text = index_text_within(body, limit)?;
        let mut out = UpstreamIndex::new();
        let mut seen = HashSet::new();
        for (name, e) in index_entries(&text)? {
            if seen.insert(e.filename.clone()) {
                out.entry(name).or_default().push(e);
            }
        }
        Ok(out)
    }
}

/// The text a whole upstream's indexes may hold together.
pub(crate) const INDEX_BUDGET: u64 = MAX_INDEX;

/// Whether `path` is a `Path` field the proxy may follow: relative to the
/// repository's `src/contrib/`, of plain segments (letters, digits, `.`,
/// `_`, `-`; never `.` or `..`). Anything else (an absolute or
/// scheme-relative URL, a host) is ignored: the upstream's index cannot
/// send the proxy to another host.
fn is_relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}

/// What a stanza and one of its lines take besides their text, about.
const STANZA: u64 = 1400;
const LINE: u64 = 130;
/// How many times its length an index may take, besides what any may:
/// CRAN's takes ten (December 2026).
const INDEX_TIMES: u64 = 24;

/// The entries of an upstream index. A paragraph that is not a control
/// file paragraph is skipped, so one bad stanza does not hide
/// every package; a document with a bad paragraph and no package paragraph
/// that parses, or an HTML page, is refused.
///
/// Each paragraph is made an entry before the next is read, and an index of
/// very many and very short ones is refused: a stanza of 26 bytes takes
/// well over a thousand once it is read.
fn index_entries(text: &str) -> Result<Vec<(String, UpstreamEntry)>, TypeError> {
    if text.trim_start().starts_with('<') {
        return Err(bad("the index is an HTML page, not PACKAGES"));
    }
    let (mut lines, mut stanzas, mut blank) = (0u64, 0u64, true);
    for line in text.lines() {
        let was = std::mem::replace(&mut blank, line.trim().is_empty());
        lines += 1;
        stanzas += u64::from(was && !blank);
    }
    let takes = stanzas * STANZA + lines * LINE + text.len() as u64;
    if !weight::fits(takes, text.len(), INDEX_TIMES) {
        return Err(bad(
            "the index has too many paragraphs for its size (`[limits] max_parsed_doc`)",
        ));
    }
    let mut out = Vec::new();
    let mut any = false;
    let mut first_error = None;
    let mut chunk = String::new();
    let mut flush = |chunk: &mut String| {
        if chunk.trim().is_empty() {
            chunk.clear();
            return;
        }
        match dcf::parse(chunk) {
            Ok(ps) => {
                any |= ps.iter().any(|p| p.contains_key("Package"));
                out.extend(ps.iter().filter_map(entry));
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
        chunk.clear();
    };
    for line in text.lines() {
        if line.trim().is_empty() {
            flush(&mut chunk);
        } else {
            chunk.push_str(line);
            chunk.push('\n');
        }
    }
    flush(&mut chunk);
    match first_error {
        Some(e) if !any => Err(bad(format!("index paragraph: {}", e.problem))),
        _ => Ok(out),
    }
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
        Some(path) if is_relative_path(path) => format!("{path}/{filename}"),
        Some(path) if !path.is_empty() => return None,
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
    // CRAN writes when the current version was published (`Published:
    // 2026-06-22 15:40:02 UTC`); story 5.3's archive-date imports read it.
    let upload_time = p.get("Published").and_then(|t| listing_time(t.trim()));
    Some((
        name.to_owned(),
        UpstreamEntry {
            version: version.to_owned(),
            filename,
            url,
            sha256,
            meta: Value::Object(meta),
            upload_time,
            ..UpstreamEntry::default()
        },
    ))
}

/// A time at the start of `text`, UTC, as a CRAN index or an HTTP
/// server's directory listing writes it: `2015-04-20 20:43`,
/// `2026-06-22 15:40:02 UTC`, or nginx's `20-Apr-2015 20:43` (story 5.3).
pub(crate) fn listing_time(text: &str) -> Option<registry_types::Millis> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut words = text.split_whitespace();
    let date = words.next()?;
    let clock = words.next().unwrap_or("00:00");
    let iso = match date.split('-').collect::<Vec<_>>()[..] {
        [y, m, d] if y.len() == 4 => format!("{y}-{m}-{d}"),
        [d, mon, y] if y.len() == 4 => {
            let m = MONTHS.iter().position(|x| *x == mon)? + 1;
            format!("{y}-{m:02}-{d:0>2}")
        }
        _ => return None,
    };
    let day = registry_types::time::parse_utc_date(&iso)?;
    let mut hms = clock.split(':').map(|p| p.parse::<i64>().ok());
    let (h, m) = (hms.next()??, hms.next()??);
    let sec = hms.next().flatten().unwrap_or(0);
    if !(0..24).contains(&h) || !(0..60).contains(&m) || !(0..61).contains(&sec) {
        return None;
    }
    Some(day + ((h * 60 + m) * 60 + sec) * 1000)
}

/// `text` past leading whitespace and markup: Apache's table listing (the
/// one CRAN serves) puts `</td><td align="right">` between a link and its
/// time (review F5).
fn after_tags(mut text: &str) -> &str {
    loop {
        text = text.trim_start();
        match text.strip_prefix('<').and_then(|t| t.split_once('>')) {
            Some((_, rest)) => text = rest,
            None => return text,
        }
    }
}

/// The key under an observation's meta that says the upstream's index no
/// longer lists the file (review F16): it is downloadable under `Archive/`
/// only, and a proxy in `upstream` index mode lists in `PACKAGES` exactly
/// what the upstream lists (INV-4).
pub const ARCHIVED: &str = "archived";

/// `meta` marked as an archived observation.
pub(crate) fn archived_meta(meta: Value) -> Value {
    let mut m = match meta {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    m.insert(ARCHIVED.to_owned(), Value::Bool(true));
    Value::Object(m)
}

/// The `{package}_{version}.tar.gz` links of an `Archive/<package>/`
/// listing (an HTTP server's directory index).
fn archive_links(package: &str, html: &str) -> Vec<UpstreamEntry> {
    let prefix = format!("{package}_");
    let mut out: Vec<UpstreamEntry> = Vec::new();
    let mut seen = HashSet::new();
    for chunk in html.split("href=").skip(1) {
        let chunk = chunk.trim_start();
        let quote = match chunk.chars().next() {
            Some(q @ ('"' | '\'')) => q,
            _ => continue,
        };
        let Some(href) = chunk[1..].split(quote).next() else {
            continue;
        };
        // The listing's "Last modified" column follows the link (story
        // 5.3): the file's upload time, which archive-date imports read.
        let upload_time = chunk
            .split_once("</a>")
            .and_then(|(_, rest)| listing_time(after_tags(rest)));
        let file = href.rsplit('/').next().unwrap_or(href);
        let Some(version) = file
            .strip_prefix(&prefix)
            .and_then(|v| v.strip_suffix(".tar.gz"))
        else {
            continue;
        };
        if !is_version(version) || !seen.insert(version.to_owned()) {
            continue;
        }
        out.push(UpstreamEntry {
            version: version.to_owned(),
            filename: file.to_owned(),
            url: file.to_owned(),
            sha256: None,
            meta: archived_meta(Value::Null),
            upload_time,
            ..UpstreamEntry::default()
        });
    }
    out
}

/// A fetched file's MD5 against its stanza's `MD5sum` (review F10): an
/// integrity check, not a security pin (the same upstream writes both).
struct Md5Check {
    expected: String,
    md5: md5::Md5,
}

impl FetchCheck for Md5Check {
    fn update(&mut self, chunk: &[u8]) {
        use md5::Digest as _;
        self.md5.update(chunk);
    }

    fn finish(self: Box<Self>) -> Result<(), FetchRefusal> {
        use md5::Digest as _;
        let got = hex::encode(self.md5.finalize());
        if got == self.expected {
            Ok(())
        } else {
            Err(FetchRefusal::Mismatch(format!(
                "MD5 {got}, the index says {}",
                self.expected
            )))
        }
    }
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
            if !weight::html_fits(&text, text.matches("href=").count()) {
                return Err(bad(
                    "the listing has too many links for its size (`[limits] max_parsed_doc`)",
                ));
            }
            archive_links(package, &text)
        } else {
            index_entries(&text)?
                .into_iter()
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

    fn fetch_check(&self, meta: &Value) -> Option<Box<dyn FetchCheck>> {
        use md5::Digest as _;
        let expected = meta["MD5sum"].as_str()?.trim().to_ascii_lowercase();
        (expected.len() == 32 && expected.bytes().all(|b| b.is_ascii_hexdigit())).then(|| {
            Box::new(Md5Check {
                expected,
                md5: md5::Md5::new(),
            }) as Box<dyn FetchCheck>
        })
    }

    fn index_url(&self, base: &str) -> Option<String> {
        Some(self.package_url(base, ""))
    }

    fn parse_index(&self, body: &[u8]) -> Result<UpstreamIndex, TypeError> {
        self.parse_index_within(body, MAX_INDEX)
    }

    /// A version the index no longer lists stays downloadable under
    /// `Archive/` (CRAN moves superseded and removed versions there):
    /// one known at its index location moves to its Archive URL, one known
    /// there already stays, its recorded digest with it; either is marked
    /// archived, so it leaves `PACKAGES`.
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
            }
            k.meta = archived_meta(k.meta);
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
    fn a_path_field_never_leaves_the_upstream() {
        let stanza = |path: &str| format!("Package: praise\nVersion: 1.0.0\nPath: {path}\n");
        for hostile in [
            "//10.0.0.1",
            "http://169.254.169.254",
            "https://evil.example/x",
            "/etc",
            "../..",
            "a/../b",
            "a//b",
            "a?b",
            "a:b",
            "./a",
        ] {
            let idx = CranCodec.parse_index(stanza(hostile).as_bytes()).unwrap();
            assert!(idx.is_empty(), "{hostile}: {idx:?}");
        }
        let idx = CranCodec
            .parse_index(stanza("Older/sub-dir_2").as_bytes())
            .unwrap();
        assert_eq!(idx["praise"][0].url, "Older/sub-dir_2/praise_1.0.0.tar.gz");
        // An announced SHA256 pins the file, lower-cased; a malformed one
        // pins nothing.
        let sha = "AB".repeat(32);
        let text = format!(
            "Package: praise\nVersion: 1.0.0\nSHA256: {sha}\n\nPackage: glue\nVersion: 1.7.0\nSHA256: xyz\n"
        );
        let idx = CranCodec.parse_index(text.as_bytes()).unwrap();
        assert_eq!(
            idx["praise"][0].sha256.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert_eq!(idx["glue"][0].sha256, None);
    }

    #[test]
    fn one_bad_stanza_does_not_hide_the_index() {
        let text =
            format!("{INDEX}\nPackage: broken\nno colon here\n\nPackage: glue\nVersion: 1.7.0\n");
        let idx = CranCodec.parse_index(text.as_bytes()).unwrap();
        assert!(
            idx.contains_key("praise") && idx.contains_key("glue"),
            "{idx:?}"
        );
        assert!(!idx.contains_key("broken"));
        let html = b"<!DOCTYPE html>\n<html><body>Package: praise\nVersion: 1.0.0\n</body></html>";
        assert!(CranCodec.parse_index(html).is_err());
        assert!(CranCodec.parse_index(&gz("<html>\n<p>oops</p>\n")).is_err());
    }

    #[test]
    fn an_index_inflating_past_the_limit_is_refused() {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let zeros = vec![b'\n'; 1 << 20];
        for _ in 0..=(MAX_INDEX >> 20) {
            e.write_all(&zeros).unwrap();
        }
        let bomb = e.finish().unwrap();
        assert!(bomb.len() < 1 << 20, "a small body");
        let err = CranCodec.parse_index(&bomb).unwrap_err();
        assert!(err.message.contains("too large"), "{}", err.message);
        let plain = vec![b'\n'; usize::try_from(MAX_INDEX).unwrap() + 1];
        let err = CranCodec.parse_index(&plain).unwrap_err();
        assert!(err.message.contains("too large"), "{}", err.message);
    }

    #[test]
    fn a_fetch_is_checked_against_the_md5sum() {
        let meta = serde_json::json!({ "MD5sum": "9E107D9D372BB6826BD81D3542A419D6" });
        let mut c = CranCodec.fetch_check(&meta).unwrap();
        c.update(b"The quick brown fox ");
        c.update(b"jumps over the lazy dog");
        assert_eq!(c.finish(), Ok(()));
        let mut c = CranCodec.fetch_check(&meta).unwrap();
        c.update(b"other bytes");
        assert!(c.finish().unwrap_err().message().contains("the index says"));
        assert!(
            CranCodec
                .fetch_check(&serde_json::json!({ "MD5sum": "xyz" }))
                .is_none()
        );
        assert!(CranCodec.fetch_check(&Value::Null).is_none());
    }

    #[test]
    fn listings_and_the_index_give_upload_times() {
        let at = |t: &str| listing_time(t).map(registry_types::time::rfc3339);
        assert_eq!(
            at("2015-04-20 20:43   72K").as_deref(),
            Some("2015-04-20T20:43:00.000Z")
        );
        assert_eq!(
            at("2026-06-22 15:40:02 UTC").as_deref(),
            Some("2026-06-22T15:40:02.000Z")
        );
        assert_eq!(
            at("20-Apr-2015 20:43    72K").as_deref(),
            Some("2015-04-20T20:43:00.000Z")
        );
        assert_eq!(at("-"), None);
        assert_eq!(at("2015-13-40 20:43"), None);
        assert_eq!(at("2015-04-20 25:00"), None);
        let html = r#"<a href="xml2_0.1.0.tar.gz">xml2_0.1.0.tar.gz</a>       2015-04-20 20:43   72K
      <a href="xml2_0.1.1.tar.gz">xml2_0.1.1.tar.gz</a>"#;
        let got = archive_links("xml2", html);
        assert_eq!(got[0].upload_time, listing_time("2015-04-20 20:43"));
        assert_eq!(got[1].upload_time, None);
        // Review F5: CRAN's Archive listing is Apache's HTML table.
        let table = r#"<tr><td valign="top"><img src="/icons/compressed.gif" alt="[   ]"></td><td><a href="xml2_0.1.0.tar.gz">xml2_0.1.0.tar.gz</a></td><td align="right">2015-04-20 20:43  </td><td align="right"> 72K</td><td>&nbsp;</td></tr>
<tr><td valign="top"><img src="/icons/compressed.gif" alt="[   ]"></td><td><a href="xml2_0.1.1.tar.gz">xml2_0.1.1.tar.gz</a></td><td align="right">2015-06-30 08:10  </td><td align="right"> 73K</td><td>&nbsp;</td></tr>"#;
        let got = archive_links("xml2", table);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].upload_time, listing_time("2015-04-20 20:43"));
        assert_eq!(got[1].upload_time, listing_time("2015-06-30 08:10"));
        let idx = CranCodec
            .parse_index(b"Package: xml2\nVersion: 1.6.0\nPublished: 2026-06-22 15:40:02 UTC\n\nPackage: cli\nVersion: 3.6.0\n")
            .unwrap();
        assert_eq!(
            idx["xml2"][0].upload_time,
            listing_time("2026-06-22 15:40:02")
        );
        assert_eq!(idx["cli"][0].upload_time, None);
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
            ..UpstreamEntry::default()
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
        let mut known = known;
        known[1].sha256 = Some("ab".repeat(32));
        let got = CranCodec.sync_merge(base, "praise", current, known);
        assert_eq!(got[0].meta[ARCHIVED], true, "carried over: archived");
        assert_eq!(got[1].meta[ARCHIVED], true);
        assert_eq!(got[2].meta[ARCHIVED], Value::Null, "listed now");
        assert_eq!(
            got[1].sha256.as_deref(),
            Some("ab".repeat(32).as_str()),
            "a moved file keeps its digest"
        );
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
