//! The host's `json_api` `mcp_servers` (E10 story 10.2 R5; host-api-v1
//! "The MCP servers API"): the MCP Registry v0.1 read API —
//! `GET v0.1/servers` (cursor pages), `GET v0.1/servers/{name}/versions`
//! and `GET v0.1/servers/{name}/versions/{version}` (`latest` too) — over
//! a type's corpus, the aggregate document at [`CORPUS_KEY`] whose lines
//! its package renders write: one MCP `ServerResponse`
//! (`{"server": <server.json>, "_meta": {…official…}}`) per published
//! version. The corpus is pre-rendered like every index document, so an
//! answer reads only what the view publishes and runs no script; held,
//! quarantined and rejected versions are in no render.
//!
//! Shapes follow the official registry's OpenAPI document (v0.1, frozen
//! since 2025-10; the pinned copy is `conformance/client/mcp/openapi.json`):
//! results are ordered by server name, then by version string, both
//! ascending (as text); `metadata.nextCursor` is `<name>:<version>` of a
//! page's last result, and a page resumes after that key whether or not
//! it is still listed.

use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The `json_api` name the host answers.
pub const API_NAME: &str = "mcp_servers";
/// The corpus an `mcp_servers` route reads.
pub const CORPUS_KEY: &str = "-/mcp/v0.1/servers/corpus";
/// The official registry's metadata key in a `ServerResponse`'s `_meta`.
pub const OFFICIAL: &str = "io.modelcontextprotocol.registry/official";
/// Results per page unless the query asks otherwise, and at most.
pub const DEFAULT_LIMIT: usize = 30;
pub const MAX_LIMIT: usize = 100;
/// The shortest non-empty `search` (after trimming).
const MIN_SEARCH: usize = 3;
/// The longest query value read.
const MAX_VALUE: usize = 1024;

/// One corpus line, parsed once.
#[derive(Clone, Debug)]
pub struct Entry {
    name: String,
    name_lc: String,
    version: String,
    is_latest: bool,
    /// `updatedAt` in ms since the epoch (`None`: unreadable).
    updated: Option<i64>,
    object: Value,
}

/// The entries of a corpus, in answer order: each line one
/// `ServerResponse` with a string `server.name` and `server.version`, or a
/// JSON list of them (a type's part for one server, all its versions);
/// anything else is skipped. Sorted by name then version as text.
pub fn parse_corpus(corpus: &[u8]) -> Vec<Entry> {
    let mut out: Vec<Entry> = corpus
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .flat_map(|v| match v {
            Value::Array(items) => items,
            one => vec![one],
        })
        .filter_map(|o| {
            let name = o["server"]["name"].as_str()?.to_owned();
            let version = o["server"]["version"].as_str()?.to_owned();
            let meta = &o["_meta"][OFFICIAL];
            Some(Entry {
                name_lc: name.to_lowercase(),
                is_latest: meta["isLatest"] == true,
                updated: meta["updatedAt"].as_str().and_then(parse_rfc3339),
                name,
                version,
                object: o,
            })
        })
        .collect();
    out.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    out
}

/// Why a request is refused (answered as `application/problem+json`, as
/// the official registry's errors are).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    BadRequest(String),
    NotFound(String),
}

impl Refusal {
    pub fn status(&self) -> u16 {
        match self {
            Refusal::BadRequest(_) => 400,
            Refusal::NotFound(_) => 404,
        }
    }

    /// The RFC 9457 problem body (the official `ErrorModel`).
    pub fn body(&self) -> Value {
        let (title, detail) = match self {
            Refusal::BadRequest(d) => ("Bad Request", d),
            Refusal::NotFound(d) => ("Not Found", d),
        };
        json!({ "title": title, "status": self.status(), "detail": detail })
    }
}

/// A list query (`GET v0.1/servers`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// After this `(name, version)` key.
    pub cursor: Option<(String, String)>,
    pub limit: usize,
    /// Lowercase text a name holds.
    pub search: Option<String>,
    /// `latest`, or an exact version.
    pub version: Option<String>,
    /// Updated after this instant (ms).
    pub updated_since: Option<i64>,
}

/// Percent-decodes a query-string component (`+` is a space).
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A query string's parameters, decoded; the last of a repeated name wins.
fn params(query: Option<&str>) -> BTreeMap<String, String> {
    query
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (decode(k), decode(v).chars().take(MAX_VALUE).collect())
        })
        .collect()
}

/// `include_deleted`, which every read takes: nothing is ever deleted
/// here (a yanked version is `deprecated` and still listed), so its value
/// only has to be a boolean.
fn include_deleted(p: &BTreeMap<String, String>) -> Result<(), Refusal> {
    match p.get("include_deleted").map(String::as_str) {
        None | Some("true" | "false") => Ok(()),
        Some(v) => Err(Refusal::BadRequest(format!(
            "include_deleted must be a boolean, not `{v}`"
        ))),
    }
}

impl Query {
    /// The list query of a request's query string; unknown parameters are
    /// ignored, as the official registry ignores them.
    pub fn parse(query: Option<&str>) -> Result<Query, Refusal> {
        let p = params(query);
        include_deleted(&p)?;
        let limit = match p.get("limit") {
            None => DEFAULT_LIMIT,
            Some(v) => match v.parse::<usize>() {
                Ok(n) if (1..=MAX_LIMIT).contains(&n) => n,
                _ => {
                    return Err(Refusal::BadRequest(format!(
                        "limit must be an integer from 1 to {MAX_LIMIT}, not `{v}`"
                    )));
                }
            },
        };
        let cursor = match p.get("cursor").filter(|c| !c.is_empty()) {
            None => None,
            Some(c) => match c.split_once(':') {
                Some((n, v)) if !n.is_empty() && !v.is_empty() => {
                    Some((n.to_owned(), v.to_owned()))
                }
                _ => {
                    return Err(Refusal::BadRequest(format!(
                        "cursor `{c}` is not a cursor this registry gave (`<name>:<version>`)"
                    )));
                }
            },
        };
        let search = match p.get("search").map(|s| s.trim()) {
            None | Some("") => None,
            Some(s) if s.chars().count() < MIN_SEARCH => {
                return Err(Refusal::BadRequest(format!(
                    "search must be at least {MIN_SEARCH} characters"
                )));
            }
            Some(s) => Some(s.to_lowercase()),
        };
        let updated_since = match p.get("updated_since").filter(|v| !v.is_empty()) {
            None => None,
            Some(v) => Some(parse_rfc3339(v).ok_or_else(|| {
                Refusal::BadRequest(format!(
                    "updated_since must be an RFC 3339 date-time, not `{v}`"
                ))
            })?),
        };
        Ok(Query {
            cursor,
            limit,
            search,
            version: p.get("version").filter(|v| !v.is_empty()).cloned(),
            updated_since,
        })
    }
}

fn page(objects: Vec<Value>, next: Option<String>) -> Value {
    let mut metadata = json!({ "count": objects.len() });
    if let Some(n) = next {
        metadata["nextCursor"] = Value::String(n);
    }
    json!({ "servers": objects, "metadata": metadata })
}

/// The answer to a list query (`ServerListResponse`).
pub fn list(entries: &[Entry], q: &Query) -> Value {
    let matching = entries.iter().filter(|e| {
        q.cursor
            .as_ref()
            .is_none_or(|(n, v)| (&e.name, &e.version) > (n, v))
            && q.search
                .as_ref()
                .is_none_or(|s| e.name_lc.contains(s.as_str()))
            && match q.version.as_deref() {
                None => true,
                Some("latest") => e.is_latest,
                Some(v) => e.version == v,
            }
            && q.updated_since
                .is_none_or(|t| e.updated.is_some_and(|u| u > t))
    });
    let mut taken: Vec<&Entry> = Vec::new();
    let mut more = false;
    for e in matching {
        if taken.len() == q.limit {
            more = true;
            break;
        }
        taken.push(e);
    }
    let next = more
        .then(|| taken.last().map(|e| format!("{}:{}", e.name, e.version)))
        .flatten();
    page(taken.into_iter().map(|e| e.object.clone()).collect(), next)
}

fn not_found(name: &str) -> Refusal {
    Refusal::NotFound(format!("Server not found: {name}"))
}

/// Every version of the server `name` (`ServerListResponse`, no cursor).
pub fn versions(entries: &[Entry], name: &str, query: Option<&str>) -> Result<Value, Refusal> {
    include_deleted(&params(query))?;
    let of: Vec<Value> = entries
        .iter()
        .filter(|e| e.name == name)
        .map(|e| e.object.clone())
        .collect();
    if of.is_empty() {
        return Err(not_found(name));
    }
    Ok(page(of, None))
}

/// One version of the server `name` (`ServerResponse`); `latest` is the
/// version its renders mark latest.
pub fn version(
    entries: &[Entry],
    name: &str,
    version: &str,
    query: Option<&str>,
) -> Result<Value, Refusal> {
    include_deleted(&params(query))?;
    entries
        .iter()
        .find(|e| {
            e.name == name
                && if version == "latest" {
                    e.is_latest
                } else {
                    e.version == version
                }
        })
        .map(|e| e.object.clone())
        .ok_or_else(|| {
            if entries.iter().any(|e| e.name == name) {
                Refusal::NotFound(format!("Server version not found: {name} {version}"))
            } else {
                not_found(name)
            }
        })
}

/// An RFC 3339 date-time (`2026-12-22T10:00:00Z`, fractional seconds and
/// a numeric offset allowed) in ms since the epoch; `None` otherwise.
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 20 || !matches!(b[10], b'T' | b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let day = registry_types::time::parse_utc_date(&text[..10])?;
    let num = |r: std::ops::Range<usize>, max: i64| -> Option<i64> {
        let p = text.get(r)?;
        if !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        p.parse::<i64>().ok().filter(|n| *n <= max)
    };
    let (h, m, s) = (num(11..13, 23)?, num(14..16, 59)?, num(17..19, 60)?);
    let mut rest = &text[19..];
    let mut ms = 0;
    if let Some(f) = rest.strip_prefix('.') {
        let digits = f.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return None;
        }
        let frac = &f[..digits];
        ms = frac[..digits.min(3)].parse::<i64>().ok()? * 10_i64.pow(3 - digits.min(3) as u32);
        rest = &f[digits..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        o if o.len() == 6 && matches!(o.as_bytes()[0], b'+' | b'-') && o.as_bytes()[3] == b':' => {
            let oh = o[1..3].parse::<i64>().ok().filter(|n| *n <= 23)?;
            let om = o[4..6].parse::<i64>().ok().filter(|n| *n <= 59)?;
            if !o[1..3]
                .bytes()
                .chain(o[4..6].bytes())
                .all(|c| c.is_ascii_digit())
            {
                return None;
            }
            let sign = if o.starts_with('-') { -1 } else { 1 };
            sign * (oh * 3600 + om * 60) * 1000
        }
        _ => return None,
    };
    Some(day + ((h * 3600 + m * 60 + s) * 1000 + ms) - offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(name: &str, version: &str, latest: bool, at: &str) -> String {
        json!({
            "server": {"name": name, "version": version, "description": "d"},
            "_meta": {OFFICIAL: {"status": "active", "publishedAt": at, "statusChangedAt": at,
                                 "updatedAt": at, "isLatest": latest}},
        })
        .to_string()
    }

    fn corpus() -> Vec<Entry> {
        // Out of order, with a line that is not a server: the host sorts.
        let weather = format!(
            "[{},{}]",
            line(
                "io.github.acme/weather",
                "1.1.0",
                true,
                "2026-12-22T10:00:00.000Z"
            ),
            line(
                "io.github.acme/weather",
                "1.0.0",
                false,
                "2026-12-21T10:00:00.000Z"
            )
        );
        let lines = [
            line(
                "com.example/files",
                "2.0.0",
                true,
                "2026-12-20T10:00:00.000Z",
            ),
            weather,
            "not json".to_owned(),
            line("dev.tools/ci", "0.1.0", true, "2026-12-19T10:00:00.000Z"),
        ];
        parse_corpus(lines.join("\n").as_bytes())
    }

    fn keys(v: &Value) -> Vec<String> {
        v["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                format!(
                    "{}:{}",
                    s["server"]["name"].as_str().unwrap(),
                    s["server"]["version"].as_str().unwrap()
                )
            })
            .collect()
    }

    #[test]
    fn pages_follow_the_cursor_by_name_then_version() {
        let e = corpus();
        let q = |s: &str| Query::parse(Some(s)).unwrap();
        let p1 = list(&e, &q("limit=2"));
        assert_eq!(keys(&p1), ["com.example/files:2.0.0", "dev.tools/ci:0.1.0"]);
        assert_eq!(
            p1["metadata"],
            json!({"count": 2, "nextCursor": "dev.tools/ci:0.1.0"})
        );
        let p2 = list(&e, &q("limit=2&cursor=dev.tools%2Fci%3A0.1.0"));
        assert_eq!(
            keys(&p2),
            [
                "io.github.acme/weather:1.0.0",
                "io.github.acme/weather:1.1.0"
            ]
        );
        assert_eq!(
            p2["metadata"],
            json!({"count": 2}),
            "the last page has no cursor"
        );
        // A cursor whose entry is gone resumes after its key.
        let p = list(&e, &q("cursor=dev.tools/ca:9"));
        assert_eq!(keys(&p)[0], "dev.tools/ci:0.1.0");
        let latest = list(&e, &q("version=latest&search=ACME"));
        assert_eq!(keys(&latest), ["io.github.acme/weather:1.1.0"]);
        let since = list(&e, &q("updated_since=2026-12-21T00:00:00Z"));
        assert_eq!(
            keys(&since),
            [
                "io.github.acme/weather:1.0.0",
                "io.github.acme/weather:1.1.0"
            ]
        );
        assert_eq!(
            keys(&list(&e, &q("version=2.0.0"))),
            ["com.example/files:2.0.0"]
        );
    }

    #[test]
    fn bad_queries_are_refused() {
        for bad in [
            "limit=0",
            "limit=101",
            "limit=x",
            "cursor=nocolon",
            "search=ab",
            "search=%20a%20",
            "updated_since=yesterday",
            "updated_since=2026-12-21",
            "include_deleted=maybe",
        ] {
            assert!(
                matches!(Query::parse(Some(bad)), Err(Refusal::BadRequest(_))),
                "{bad}"
            );
        }
        assert_eq!(Query::parse(None).unwrap().limit, DEFAULT_LIMIT);
        assert!(Query::parse(Some("search=+&cursor=&unknown=1")).is_ok());
    }

    #[test]
    fn versions_and_latest() {
        let e = corpus();
        let v = versions(&e, "io.github.acme/weather", None).unwrap();
        assert_eq!(
            keys(&v),
            [
                "io.github.acme/weather:1.0.0",
                "io.github.acme/weather:1.1.0"
            ]
        );
        assert_eq!(v["metadata"], json!({"count": 2}));
        let l = version(&e, "io.github.acme/weather", "latest", None).unwrap();
        assert_eq!(l["server"]["version"], "1.1.0");
        let one = version(&e, "io.github.acme/weather", "1.0.0", None).unwrap();
        assert_eq!(one["_meta"][OFFICIAL]["isLatest"], false);
        assert_eq!(
            versions(&e, "io.github.acme/nope", None)
                .unwrap_err()
                .status(),
            404
        );
        assert_eq!(
            version(&e, "io.github.acme/weather", "9", None)
                .unwrap_err()
                .status(),
            404
        );
        assert_eq!(
            Refusal::NotFound("x".into()).body(),
            json!({"title": "Not Found", "status": 404, "detail": "x"})
        );
    }

    #[test]
    fn rfc3339_times() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("1970-01-01T00:00:01.5Z"), Some(1500));
        assert_eq!(parse_rfc3339("1970-01-01T01:00:00+01:00"), Some(0));
        assert_eq!(
            parse_rfc3339("2025-08-07T13:15:04.280Z"),
            Some(1_754_572_504_280)
        );
        for bad in [
            "",
            "1970-01-01",
            "1970-01-01T00:00:00",
            "1970-01-01T24:00:00Z",
            "1970-13-01T00:00:00Z",
            "1970-01-01T00:00:00.Z",
            "1970-01-01T00:00:00+1:00",
        ] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }
}
