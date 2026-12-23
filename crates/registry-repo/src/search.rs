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

/// One corpus line, parsed once: the fields a query reads, lowercased,
/// and the object the answer carries.
#[derive(Clone, Debug)]
pub struct Entry {
    name: String,
    name_lc: String,
    description_lc: String,
    keywords_lc: Vec<String>,
    object: Value,
}

/// The entries of a corpus (one JSON object with a string `name` per
/// line; any other line is skipped).
pub fn parse_corpus(corpus: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    for line in corpus.split(|b| *b == b'\n') {
        let Ok(e) = serde_json::from_slice::<Value>(line) else {
            continue;
        };
        let Some(name) = e["name"].as_str().map(str::to_owned) else {
            continue;
        };
        out.push(Entry {
            name_lc: name.to_lowercase(),
            name,
            description_lc: e["description"].as_str().unwrap_or("").to_lowercase(),
            keywords_lc: e["keywords"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|k| k.as_str().map(str::to_lowercase))
                .collect(),
            object: e,
        });
    }
    out
}

/// Corpora parsed per request at most (code review 8.1 F49): an LRU of
/// parsed corpora by digest, at most [`CACHE_ENTRIES`] of them and
/// [`CACHE_BYTES`] of corpus text; one larger than [`CACHE_MAX_ONE`] is
/// parsed for its request and not kept.
pub const CACHE_ENTRIES: usize = 16;
pub const CACHE_BYTES: usize = 256 << 20;
pub const CACHE_MAX_ONE: usize = 64 << 20;

/// A cached corpus: its digest, its size in bytes, its entries.
type Cached<T> = (registry_types::Digest, usize, std::sync::Arc<Vec<T>>);

/// See [`CACHE_ENTRIES`]. `T` is a corpus line as a `json_api` parses it:
/// a search [`Entry`], or an MCP server version (story 10.2,
/// [`crate::mcp::Entry`]); `parse` turns a corpus into them.
pub struct CorpusCache<T = Entry> {
    /// Most recently used last: (digest, corpus bytes, entries).
    lru: std::sync::Mutex<Vec<Cached<T>>>,
    parses: std::sync::atomic::AtomicU64,
    parse: fn(&[u8]) -> Vec<T>,
}

impl Default for CorpusCache<Entry> {
    fn default() -> Self {
        Self::new(parse_corpus)
    }
}

impl<T> CorpusCache<T> {
    /// A cache whose corpora `parse` reads.
    pub fn new(parse: fn(&[u8]) -> Vec<T>) -> Self {
        Self {
            lru: std::sync::Mutex::default(),
            parses: std::sync::atomic::AtomicU64::default(),
            parse,
        }
    }

    /// The parsed corpus of `digest`, reading its bytes with `load` (and
    /// parsing them) only when it is not cached.
    pub async fn get<F, Fut, E>(
        &self,
        digest: registry_types::Digest,
        load: F,
    ) -> Result<std::sync::Arc<Vec<T>>, E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, E>>,
    {
        {
            let mut lru = self.lru.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = lru.iter().position(|(d, _, _)| *d == digest) {
                let hit = lru.remove(i);
                let entries = hit.2.clone();
                lru.push(hit);
                return Ok(entries);
            }
        }
        let bytes = load().await?;
        self.parses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let entries = std::sync::Arc::new((self.parse)(&bytes));
        if bytes.len() <= CACHE_MAX_ONE {
            let mut lru = self.lru.lock().unwrap_or_else(|e| e.into_inner());
            if !lru.iter().any(|(d, _, _)| *d == digest) {
                lru.push((digest, bytes.len(), entries.clone()));
            }
            while lru.len() > CACHE_ENTRIES
                || lru.iter().map(|(_, n, _)| n).sum::<usize>() > CACHE_BYTES
            {
                lru.remove(0);
            }
        }
        Ok(entries)
    }

    /// How many corpora were parsed (cache misses).
    pub fn parses(&self) -> u64 {
        self.parses.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// How well an entry matches: 3 its name is the text, 2 its name holds
/// every word, 1 the words are found in its description or keywords too;
/// `None`: no match.
fn rank(q: &Query, e: &Entry) -> Option<u8> {
    let name = &e.name_lc;
    let keywords = &e.keywords_lc;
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
    let description = &e.description_lc;
    if !q.text.is_empty() && *name == q.text {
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

/// The answer to `q` over a parsed corpus: matches by rank, then name;
/// the page `from`, `size` long; `total` counts every match. Scores are
/// 0: the registry keeps no quality, popularity or maintenance measures.
pub fn search(entries: &[Entry], q: &Query) -> Value {
    let mut hits: Vec<(u8, &Entry)> = entries
        .iter()
        .filter_map(|e| rank(q, e).map(|r| (r, e)))
        .collect();
    hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
    let total = hits.len();
    let objects: Vec<Value> = hits
        .into_iter()
        .skip(q.from)
        .take(q.size)
        .map(|(r, e)| {
            json!({
                "package": e.object,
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
        let r = search(
            &parse_corpus(&corpus()),
            &Query::parse(Some("text=acme&size=20")),
        );
        assert_eq!(names(&r), ["acme", "@acme/utils", "left-pad"]);
        assert_eq!(r["total"], 3);
        assert_eq!(r["objects"][0]["score"]["final"], 0);
        let page = search(
            &parse_corpus(&corpus()),
            &Query::parse(Some("text=acme&from=1&size=1")),
        );
        assert_eq!(
            (names(&page), page["total"].as_u64()),
            (vec!["@acme/utils"], Some(3))
        );
        let r = search(
            &parse_corpus(&corpus()),
            &Query::parse(Some("text=ACME+helpers")),
        );
        assert_eq!(names(&r), ["@acme/utils"]);
        let r = search(
            &parse_corpus(&corpus()),
            &Query::parse(Some("text=keywords%3Astring")),
        );
        assert_eq!(names(&r), ["left-pad"]);
        let r = search(
            &parse_corpus(&corpus()),
            &Query::parse(Some("text=acme%20scope:acme")),
        );
        assert_eq!(names(&r), ["@acme/utils"]);
        assert_eq!(
            search(&parse_corpus(&corpus()), &Query::parse(Some("text=zzz")))["total"],
            0
        );
        assert_eq!(Query::parse(Some("size=9999")).size, MAX_SIZE);
        assert_eq!(Query::parse(Some("size=0")).size, 1);
        assert_eq!(Query::parse(None).size, DEFAULT_SIZE);
        assert_eq!(decode("a%2Fb+c%zz%4"), "a/b c%zz%4");
    }

    #[tokio::test]
    async fn a_corpus_is_parsed_once_per_digest() {
        let cache = CorpusCache::default();
        let one = registry_types::Digest::from_bytes([1; 32]);
        let two = registry_types::Digest::from_bytes([2; 32]);
        let load = || async { Ok::<_, ()>(corpus()) };
        let q = Query::parse(Some("text=acme"));
        for _ in 0..3 {
            let e = cache.get(one, load).await.unwrap();
            assert_eq!(search(&e, &q)["total"], 3);
        }
        assert_eq!(cache.parses(), 1, "one digest, one parse");
        cache.get(two, load).await.unwrap();
        assert_eq!(cache.parses(), 2, "a new digest is parsed");
        cache.get(one, load).await.unwrap();
        assert_eq!(cache.parses(), 2);
        // Past the entry limit the least recently used goes.
        for i in 3..(3 + CACHE_ENTRIES as u8) {
            cache
                .get(registry_types::Digest::from_bytes([i; 32]), load)
                .await
                .unwrap();
        }
        let before = cache.parses();
        cache.get(two, load).await.unwrap();
        assert_eq!(cache.parses(), before + 1, "evicted, parsed again");
    }

    #[test]
    fn encoded_keys_and_empty_scopes_are_read_as_meant() {
        assert_eq!(Query::parse(Some("te%78t=acme&si%7Ae=3")).text, "acme");
        assert_eq!(Query::parse(Some("te%78t=acme&si%7Ae=3")).size, 3);
        for q in ["text=acme+scope:", "text=acme+scope:@"] {
            let q = Query::parse(Some(q));
            assert_eq!(q.scope, None);
            assert_eq!(search(&parse_corpus(&corpus()), &q)["total"], 3);
        }
    }
}
