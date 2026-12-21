//! The host's `json_api` `search` behaviour (E08 story 8.1 R3;
//! host-api-v1 `json_api`): a text query over a type's search corpus, the
//! aggregate document at [`CORPUS_KEY`] that its package renders write
//! one JSON object per line of (`name`, `description`, `keywords`, and
//! whatever else the type's clients show). The corpus is pre-rendered like
//! every index document, so a query reads only what the view publishes
//! and never varies by caller; quarantined and unpublished versions are in
//! no render, so in no answer. The answer is npm's `/-/v1/search` shape,
//! the one search API the ecosystems served here speak.

use serde_json::{Value, json};

/// The corpus a `search` route reads.
pub const CORPUS_KEY: &str = "-/v1/search/corpus";
/// Results per page unless the query asks otherwise, and at most.
pub const DEFAULT_SIZE: usize = 20;
pub const MAX_SIZE: usize = 250;
/// The longest query text read.
const MAX_TEXT: usize = 1024;

/// A parsed search query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    /// Lowercase words every match holds (in its name, description or
    /// keywords).
    pub words: Vec<String>,
    /// `keywords:a,b`: a match lists one of these keywords.
    pub keywords: Vec<String>,
    /// `scope:acme`: a match is in this scope.
    pub scope: Option<String>,
    /// The whole text, lowercase, for exact-name matches.
    pub text: String,
    pub from: usize,
    pub size: usize,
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

impl Query {
    /// The query of a request's query string: `text`, `size` (1 to
    /// [`MAX_SIZE`]) and `from`; unknown parameters (npm's `quality`,
    /// `popularity`, `maintenance` weights) are ignored, as are qualifiers
    /// other than `keywords:` and `scope:`.
    pub fn parse(query: Option<&str>) -> Query {
        let mut q = Query {
            size: DEFAULT_SIZE,
            ..Query::default()
        };
        for pair in query.unwrap_or("").split('&') {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let v = decode(v);
            match decode(k).as_str() {
                "text" => q.text = v.chars().take(MAX_TEXT).collect::<String>().to_lowercase(),
                "size" => {
                    if let Ok(n) = v.parse::<usize>() {
                        q.size = n.clamp(1, MAX_SIZE);
                    }
                }
                "from" => {
                    if let Ok(n) = v.parse::<usize>() {
                        q.from = n;
                    }
                }
                _ => {}
            }
        }
        let mut plain = Vec::new();
        for w in q.text.split_whitespace() {
            if let Some(k) = w.strip_prefix("keywords:") {
                q.keywords
                    .extend(k.split(',').filter(|k| !k.is_empty()).map(str::to_owned));
            } else if let Some(s) = w.strip_prefix("scope:") {
                // `scope:` or `scope:@` names no scope: no filter.
                let s = s.trim_start_matches('@');
                if !s.is_empty() {
                    q.scope = Some(s.to_owned());
                }
            } else if w.contains(':') {
                // Another qualifier (author:, is:, not:, boost-exact:):
                // nothing the corpus holds answers it.
            } else {
                plain.push(w.to_owned());
            }
        }
        q.text = plain.join(" ");
        q.words = plain;
        q
    }
}

/// How well an entry matches: 3 its name is the text, 2 its name holds
/// every word, 1 the words are found in its description or keywords too;
/// `None`: no match.
fn rank(q: &Query, e: &Value) -> Option<u8> {
    let name = e["name"].as_str()?.to_lowercase();
    let keywords: Vec<String> = e["keywords"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|k| k.as_str().map(str::to_lowercase))
        .collect();
    if !q.keywords.is_empty() && !q.keywords.iter().any(|k| keywords.contains(k)) {
        return None;
    }
    if let Some(s) = &q.scope {
        let in_scope = match name.strip_prefix('@').and_then(|r| r.split_once('/')) {
            Some((scope, _)) => scope == s,
            None => s == "unscoped",
        };
        if !in_scope {
            return None;
        }
    }
    let description = e["description"].as_str().unwrap_or("").to_lowercase();
    if !q.text.is_empty() && name == q.text {
        return Some(3);
    }
    if q.words.iter().all(|w| name.contains(w.as_str())) {
        return Some(2);
    }
    let found = |w: &String| {
        name.contains(w.as_str())
            || description.contains(w.as_str())
            || keywords.iter().any(|k| k.contains(w.as_str()))
    };
    q.words.iter().all(found).then_some(1)
}

/// The answer to `q` over `corpus` (one JSON object per line; a line that
/// is not one is skipped): matches by rank, then name; the page `from`,
/// `size` long; `total` counts every match. Scores are 0: the registry
/// keeps no quality, popularity or maintenance measures.
pub fn search(corpus: &[u8], q: &Query) -> Value {
    let mut hits: Vec<(u8, String, Value)> = Vec::new();
    for line in corpus.split(|b| *b == b'\n') {
        let Ok(e) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        if !e.is_object() {
            continue;
        }
        if let Some(r) = rank(q, &e) {
            let name = e["name"].as_str().unwrap_or("").to_owned();
            hits.push((r, name, e));
        }
    }
    hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let total = hits.len();
    let objects: Vec<Value> = hits
        .into_iter()
        .skip(q.from)
        .take(q.size)
        .map(|(r, _, e)| {
            json!({
                "package": e,
                "score": {"final": 0, "detail": {"quality": 0, "popularity": 0, "maintenance": 0}},
                "searchScore": r,
            })
        })
        .collect();
    json!({ "objects": objects, "total": total })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus() -> Vec<u8> {
        [
            json!({"name": "@acme/utils", "description": "Acme helpers", "keywords": ["acme"]}),
            json!({"name": "acme", "description": "the acme core"}),
            json!({"name": "left-pad", "description": "pads, made by acme", "keywords": ["string"]}),
            json!({"name": "other", "description": "nothing here"}),
        ]
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("\nnot json\n")
        .into_bytes()
    }

    fn names(v: &Value) -> Vec<&str> {
        v["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["package"]["name"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn names_rank_before_descriptions() {
        let r = search(&corpus(), &Query::parse(Some("text=acme&size=20")));
        assert_eq!(names(&r), ["acme", "@acme/utils", "left-pad"]);
        assert_eq!(r["total"], 3);
        assert_eq!(r["objects"][0]["score"]["final"], 0);
        let page = search(&corpus(), &Query::parse(Some("text=acme&from=1&size=1")));
        assert_eq!(
            (names(&page), page["total"].as_u64()),
            (vec!["@acme/utils"], Some(3))
        );
        let r = search(&corpus(), &Query::parse(Some("text=ACME+helpers")));
        assert_eq!(names(&r), ["@acme/utils"]);
        let r = search(&corpus(), &Query::parse(Some("text=keywords%3Astring")));
        assert_eq!(names(&r), ["left-pad"]);
        let r = search(&corpus(), &Query::parse(Some("text=acme%20scope:acme")));
        assert_eq!(names(&r), ["@acme/utils"]);
        assert_eq!(
            search(&corpus(), &Query::parse(Some("text=zzz")))["total"],
            0
        );
        assert_eq!(Query::parse(Some("size=9999")).size, MAX_SIZE);
        assert_eq!(Query::parse(Some("size=0")).size, 1);
        assert_eq!(Query::parse(None).size, DEFAULT_SIZE);
        assert_eq!(decode("a%2Fb+c%zz%4"), "a/b c%zz%4");
    }

    #[test]
    fn encoded_keys_and_empty_scopes_are_read_as_meant() {
        assert_eq!(Query::parse(Some("te%78t=acme&si%7Ae=3")).text, "acme");
        assert_eq!(Query::parse(Some("te%78t=acme&si%7Ae=3")).size, 3);
        for q in ["text=acme+scope:", "text=acme+scope:@"] {
            let q = Query::parse(Some(q));
            assert_eq!(q.scope, None);
            assert_eq!(search(&corpus(), &q)["total"], 3);
        }
    }
}
