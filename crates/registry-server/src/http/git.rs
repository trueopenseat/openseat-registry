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
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

/// The largest document a git view holds.
const MAX_DOC: usize = 64 << 20;
/// Generated repositories kept, by document key and digest.
const CACHED: usize = 16;

/// Generated repositories, by document key and digest, oldest first.
type Cache = Mutex<VecDeque<((String, String), Arc<Generated>)>>;

fn cache() -> &'static Cache {
    static C: OnceLock<Cache> = OnceLock::new();
    C.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn invalid(problem: String) -> Error {
    Error::new(RegistryCode::RequestInvalid, "the git request is not valid")
        .with_detail(serde_json::json!({ "problem": problem }))
}

/// Whether the repository serves its git view.
pub(super) fn switched_on(r: &Repository) -> bool {
    RepoSettings::parse(r.kind, &r.config).is_ok_and(|s| s.git_marketplace)
}

/// The generated repository of the view's document `key`.
async fn generated(
    state: &State,
    r: &Repository,
    view: &View,
    key: &str,
) -> Result<Arc<Generated>, Error> {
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
    let id = (key.to_owned(), digest.clone());
    if let Some(hit) = cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .find(|(k, _)| *k == id)
        .map(|(_, g)| g.clone())
    {
        return Ok(hit);
    }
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
    let (path, d) = (key.to_owned(), digest.clone());
    let g = tokio::task::spawn_blocking(move || Arc::new(git::generate(&path, &bytes, &d)))
        .await
        .map_err(|e| Error::new(RegistryCode::RequestBusy, format!("generating: {e}")))?;
    let mut c = cache().lock().unwrap_or_else(|p| p.into_inner());
    if c.len() >= CACHED {
        c.pop_front();
    }
    c.push_back((id, g.clone()));
    Ok(g)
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
                let g = generated(state, r, view, key).await?;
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
    let g = generated(state, r, view, key).await?;
    let out = git::upload_pack(&g, &request).map_err(invalid)?;
    Ok(answer(r, "application/x-git-upload-pack-result", out))
}
