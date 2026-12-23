//! A repository's read-only git view (story 10.3, E10 R8; route kind
//! `git`): with `config.git_marketplace` on, the root document a type's
//! `git` routes name (a `claude-code` catalog's
//! `.claude-plugin/marketplace.json`) is served as the only file of a
//! generated git repository, over the smart HTTP protocol, for clone and
//! fetch. The bytes are the stored document's, as `GET` of the document
//! serves them, so the git view lists exactly the same pinned archives.
//! A push is refused (`403`); with the switch off every git path answers
//! as an unknown path. Auth is the repository's own: a private
//! repository's git view is the uniform `401` without a read credential
//! (git sends a token as its Basic password).

use super::State;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use registry_repo::IndexResponse;
use registry_repo::git::{self, Generated};
use registry_repo::settings::RepoSettings;
use registry_repo::types::{Matched, RouteKind};
use registry_repo::views::View;
use registry_store::Repository;
use registry_types::{Error, RegistryCode, Visibility};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The largest document a git view holds.
const MAX_DOC: usize = 64 << 20;
/// Generated repositories kept, by repository, document key and digest.
const CACHED: usize = 16;
/// The most bytes of packs the kept repositories hold together (code
/// review 10.3 B5, I9): a repository past it is served, not kept.
const CACHED_BYTES: usize = 128 << 20;

/// How long after its last advertisement (`info/refs`) a commit that is
/// no longer current is still served (code review 10.3 F3): a client's
/// `info/refs` and its upload-pack requests follow each other within it,
/// and a client cannot keep an earlier catalog alive past it.
const ADVERTISED_FOR: Duration = Duration::from_secs(120);
/// Generations of different repositories running at once.
const GENERATING: usize = 4;

/// A generated repository's identity: the repository's id, the document
/// key and the document's digest.
type Id = (String, String, String);

/// A kept repository: when its commit was last advertised, if it was.
struct Entry {
    id: Id,
    generated: Arc<Generated>,
    advertised: Option<Instant>,
}

/// Generated repositories, least recently used first, within a count and
/// a byte budget.
struct Cache {
    entries: VecDeque<Entry>,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl Cache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Cache {
            entries: VecDeque::new(),
            bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    /// The repository `id`, now the most recently used.
    fn get(&mut self, id: &Id) -> Option<Arc<Generated>> {
        let at = self.entries.iter().position(|e| e.id == *id)?;
        let e = self.entries.remove(at)?;
        let g = e.generated.clone();
        self.entries.push_back(e);
        Some(g)
    }

    /// Records that `id`'s commit was advertised at `now`.
    fn stamp(&mut self, id: &Id, now: Instant) {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == *id) {
            e.advertised = Some(now);
        }
    }

    /// A kept repository of the same repository and document whose commit
    /// is `commit` (an earlier catalog a client was just shown), when it
    /// was advertised within [`ADVERTISED_FOR`] of `now`. Neither its
    /// place nor its stamp changes: serving an earlier commit never keeps
    /// it longer (code review 10.3 F3).
    fn by_commit(
        &self,
        repo: &str,
        key: &str,
        commit: &str,
        now: Instant,
    ) -> Option<Arc<Generated>> {
        self.entries
            .iter()
            .find(|e| e.id.0 == repo && e.id.1 == key && e.generated.commit == commit)
            .filter(|e| {
                e.advertised
                    .is_some_and(|at| now.saturating_duration_since(at) <= ADVERTISED_FOR)
            })
            .map(|e| e.generated.clone())
    }

    fn insert(&mut self, id: Id, g: Arc<Generated>) {
        let size = g.pack.len();
        if size > self.max_bytes || self.entries.iter().any(|e| e.id == id) {
            return;
        }
        while !self.entries.is_empty()
            && (self.entries.len() >= self.max_entries || self.bytes + size > self.max_bytes)
        {
            if let Some(old) = self.entries.pop_front() {
                self.bytes -= old.generated.pack.len();
            }
        }
        self.bytes += size;
        self.entries.push_back(Entry {
            id,
            generated: g,
            advertised: None,
        });
    }
}

/// The kept repositories, one generation at a time per repository (code
/// review 10.3 B5: concurrent misses of one repository wait for one
/// generation, not one each), and at most [`GENERATING`] at once in all,
/// so a caller rotating repositories cannot fill the blocking pool, and
/// a slow read of one repository's document does not stall the others.
struct Views {
    cache: Mutex<Cache>,
    flights: Mutex<HashMap<Id, Arc<tokio::sync::Mutex<()>>>>,
    slots: tokio::sync::Semaphore,
}

impl Views {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Views {
            cache: Mutex::new(Cache::new(max_entries, max_bytes)),
            flights: Mutex::new(HashMap::new()),
            slots: tokio::sync::Semaphore::new(GENERATING),
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn flights(&self) -> std::sync::MutexGuard<'_, HashMap<Id, Arc<tokio::sync::Mutex<()>>>> {
        self.flights.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The repository `id`, generated by `make` when it is not kept.
    async fn get_or_generate<F, Fut>(&self, id: Id, make: F) -> Result<Arc<Generated>, Error>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Generated, Error>>,
    {
        if let Some(g) = self.cache().get(&id) {
            return Ok(g);
        }
        let flight = self.flights().entry(id.clone()).or_default().clone();
        let out = {
            let _one = flight.lock().await;
            let kept = self.cache().get(&id);
            match kept {
                Some(g) => Ok(g),
                None => {
                    let _slot = self.slots.acquire().await.map_err(|_| {
                        Error::new(RegistryCode::RequestBusy, "the git view is closing")
                    })?;
                    let made = make().await.map(Arc::new);
                    if let Ok(g) = &made {
                        self.cache().insert(id.clone(), g.clone());
                    }
                    made
                }
            }
        };
        // The last one out removes the flight (the map's and ours left).
        let mut flights = self.flights();
        if flights
            .get(&id)
            .is_some_and(|f| Arc::ptr_eq(f, &flight) && Arc::strong_count(f) <= 2)
        {
            flights.remove(&id);
        }
        out
    }
}

fn views() -> &'static Views {
    static V: OnceLock<Views> = OnceLock::new();
    V.get_or_init(|| Views::new(CACHED, CACHED_BYTES))
}

fn invalid(problem: String) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the git request is not valid")
        .with_detail(serde_json::json!({ "problem": problem }))
}

/// Whether the repository serves its git view.
pub(super) fn switched_on(r: &Repository) -> bool {
    RepoSettings::parse(r.kind, &r.config).is_ok_and(|s| s.git_marketplace)
}

/// The generated repository of the view's document `key`, with its id.
async fn generated(
    state: &State,
    r: &Repository,
    view: &View,
    key: &str,
) -> Result<(Id, Arc<Generated>), Error> {
    let m = Matched {
        kind: RouteKind::IndexDoc {
            key: key.to_owned(),
        },
        params: Default::default(),
    };
    let served = state
        .repos
        .serve_view_index(r, view, &m, registry_repo::DEFAULT_VARIANT, None)
        .await?;
    let IndexResponse::Body { mut body, .. } = served else {
        return Err(Error::new(
            RegistryCode::RequestBusy,
            "an unconditional read answered not modified",
        ));
    };
    let digest = body.digest.hex();
    let id = (r.id.to_string(), key.to_owned(), digest.clone());
    let g = views()
        .get_or_generate(id.clone(), || async move {
            let mut bytes = Vec::new();
            while let Some(chunk) = body.stream.next().await {
                let chunk = chunk.map_err(|e| {
                    Error::new(
                        RegistryCode::BlobUnavailable,
                        format!("reading an index document: {e}"),
                    )
                })?;
                if bytes.len() + chunk.len() > MAX_DOC {
                    return Err(Error::new(
                        RegistryCode::RequestTooLarge,
                        "the document is larger than a git view holds",
                    ));
                }
                bytes.extend_from_slice(&chunk);
            }
            let path = key.to_owned();
            tokio::task::spawn_blocking(move || git::generate(&path, &bytes, &digest))
                .await
                .map_err(|e| Error::new(RegistryCode::RequestBusy, format!("generating: {e}")))
        })
        .await?;
    Ok((id, g))
}

fn cache_control(r: &Repository) -> &'static str {
    if r.visibility == Visibility::Public {
        "no-cache"
    } else {
        "private, no-cache"
    }
}

fn answer(r: &Repository, content_type: &'static str, body: Vec<u8>) -> Response {
    let mut resp = (StatusCode::OK, Body::from(body)).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control(r)),
    );
    resp
}

fn read_only() -> Error {
    Error::new(
        RegistryCode::AuthForbidden,
        "this git repository is generated from the published catalog and read-only: publish through the registry",
    )
}

/// One `git` route's answer. `path` is the request's path within the
/// repository; `None` when the request is no git request this view
/// answers (an unknown path).
pub(super) async fn answer_route(
    state: &State,
    r: &Repository,
    view: &View,
    path: &str,
    key: &str,
    req: Request,
) -> Result<Response, Error> {
    if path.ends_with(git::RECEIVE_PACK) {
        return Err(read_only());
    }
    if path.ends_with("info/refs") {
        let service = req
            .uri()
            .query()
            .unwrap_or_default()
            .split('&')
            .find_map(|kv| kv.strip_prefix("service="))
            .unwrap_or_default()
            .to_owned();
        return match service.as_str() {
            git::UPLOAD_PACK => {
                let (id, g) = generated(state, r, view, key).await?;
                views().cache().stamp(&id, Instant::now());
                Ok(answer(
                    r,
                    "application/x-git-upload-pack-advertisement",
                    git::advertisement(&g.commit),
                ))
            }
            git::RECEIVE_PACK => Err(read_only()),
            // The dumb protocol is not served.
            _ => Err(Error::new(RegistryCode::RequestNotFound, "no such route")),
        };
    }
    // `git-upload-pack`.
    let gzip = req
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"gzip"));
    let raw = axum::body::to_bytes(req.into_body(), git::MAX_REQUEST)
        .await
        .map_err(|_| {
            Error::new(
                RegistryCode::RequestTooLarge,
                format!(
                    "an upload-pack request is at most {} bytes",
                    git::MAX_REQUEST
                ),
            )
        })?;
    let body = if gzip {
        git::gunzip(&raw).map_err(invalid)?
    } else {
        raw.to_vec()
    };
    let request = git::parse_request(&body).map_err(invalid)?;
    let (_, mut g) = generated(state, r, view, key).await?;
    // Smart HTTP is stateless: a catalog published between the client's
    // `info/refs` and this request made another commit current. The one
    // it was shown is served while this process keeps it and within
    // `ADVERTISED_FOR` of its last advertisement (code review 10.3 I2,
    // F3); any other want is git's `ERR … not our ref` (F393).
    if let Some(w) = request.wants.iter().find(|w| **w != g.commit)
        && let Some(earlier) = views()
            .cache()
            .by_commit(&r.id.to_string(), key, w, Instant::now())
    {
        g = earlier;
    }
    let out = git::upload_pack(&g, &request);
    Ok(answer(r, "application/x-git-upload-pack-result", out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(commit: &str, size: usize) -> Arc<Generated> {
        Arc::new(Generated {
            commit: commit.to_owned(),
            pack: vec![0; size],
        })
    }

    fn id(repo: &str, digest: &str) -> Id {
        (repo.to_owned(), "m.json".to_owned(), digest.to_owned())
    }

    /// Code review 10.3 B5, I9: the least recently used repository goes
    /// first, within a count and a byte budget; one past the budget is
    /// not kept.
    #[test]
    fn the_cache_keeps_the_recently_used_within_its_budget() {
        let mut c = Cache::new(3, 100);
        c.insert(id("r", "1"), g("c1", 40));
        c.insert(id("r", "2"), g("c2", 40));
        assert!(c.get(&id("r", "1")).is_some());
        // 120 bytes: the least recently used (`2`) goes.
        c.insert(id("r", "3"), g("c3", 40));
        assert!(c.get(&id("r", "2")).is_none());
        assert!(c.get(&id("r", "1")).is_some());
        assert_eq!(c.bytes, 80);
        c.insert(id("r", "4"), g("c4", 101));
        assert!(c.get(&id("r", "4")).is_none());
        assert_eq!(c.bytes, 80);
        // By count.
        c.insert(id("r", "5"), g("c5", 1));
        c.insert(id("r", "6"), g("c6", 1));
        assert_eq!(c.entries.len(), 3);
        // An earlier commit, of the same repository and document only.
        let now = Instant::now();
        c.stamp(&id("r", "5"), now);
        assert!(c.by_commit("r", "m.json", "c5", now).is_some());
        assert!(c.by_commit("other", "m.json", "c5", now).is_none());
        assert!(c.by_commit("r", "x.json", "c5", now).is_none());
    }

    /// Code review 10.3 F3: a commit that is no longer current is served
    /// only within `ADVERTISED_FOR` of its last advertisement, and
    /// serving it neither restamps it nor makes it recently used.
    #[test]
    fn an_earlier_commit_is_served_only_shortly_after_its_advertisement() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut c = Cache::new(2, 100);
        c.insert(id("r", "1"), g("c1", 1));
        // Never advertised: not served.
        assert!(c.by_commit("r", "m.json", "c1", t0).is_none());
        c.stamp(&id("r", "1"), t0);
        assert!(c.by_commit("r", "m.json", "c1", at(60)).is_some());
        assert!(c.by_commit("r", "m.json", "c1", at(120)).is_some());
        // Served at 60 s and 120 s, still timed from its advertisement.
        assert!(c.by_commit("r", "m.json", "c1", at(121)).is_none());
        // Advertised again (`info/refs`): served again for as long.
        c.stamp(&id("r", "1"), at(200));
        assert!(c.by_commit("r", "m.json", "c1", at(320)).is_some());
        assert!(c.by_commit("r", "m.json", "c1", at(321)).is_none());
        // Serving it does not make it the most recently used: the next
        // insertion past the count evicts it, not the newer one.
        c.insert(id("r", "2"), g("c2", 1));
        assert!(c.by_commit("r", "m.json", "c1", at(300)).is_some());
        c.insert(id("r", "3"), g("c3", 1));
        assert!(
            c.get(&id("r", "1")).is_none(),
            "the earlier commit went first"
        );
        assert!(c.get(&id("r", "2")).is_some());
    }

    /// Code review 10.3 F3 (minor): one repository's slow generation does
    /// not hold another's.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_slow_generation_does_not_hold_another_repository() {
        let v = Arc::new(Views::new(16, 1 << 20));
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let slow = {
            let v = v.clone();
            tokio::spawn(async move {
                v.get_or_generate(id("slow", "1"), || async move {
                    let _ = wait.await;
                    Ok(git::generate("m.json", b"{}", "1"))
                })
                .await
                .unwrap()
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let other = tokio::time::timeout(
            Duration::from_secs(5),
            v.get_or_generate(id("other", "1"), || async {
                Ok(git::generate("m.json", b"[]", "2"))
            }),
        )
        .await;
        assert!(other.is_ok(), "another repository waited for the slow one");
        let _ = release.send(());
        slow.await.unwrap();
        assert!(v.flights().is_empty(), "no flight is left behind");
    }

    /// Code review 10.3 B5: concurrent misses of one repository generate
    /// it once.
    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_misses_generate_once() {
        let v = Arc::new(Views::new(16, 1 << 20));
        let made = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (v, made) = (v.clone(), made.clone());
            tasks.push(tokio::spawn(async move {
                v.get_or_generate(id("r", "1"), || async move {
                    made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    Ok(git::generate("m.json", b"{}", "1"))
                })
                .await
                .unwrap()
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
