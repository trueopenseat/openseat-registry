//! `GET /-/blobs/sha256/{hex}?job&exp&kid&sig` (signed-blob-url.md): the
//! workers' read. Without all four query parameters the path matches no
//! route and answers exactly like any unknown path; a bad signature or
//! digest is `403 blob.url_invalid`, a late one `403 blob.url_expired`.

use super::State;
use axum::body::Body;
use axum::extract::{Path, RawQuery, State as St};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;

pub async fn signed(
    St(state): St<State>,
    Path(hex): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let range = super::eco::range(&headers);
    state.lease.test_blob_delay().await;
    match state.repos.open_signed(&hex, query.as_deref(), range).await {
        Ok(b) => {
            let partial = b.range.start > 0 || b.range.end < b.total;
            let mut builder = Response::builder()
                .status(if partial {
                    StatusCode::PARTIAL_CONTENT
                } else {
                    StatusCode::OK
                })
                .header(header::ETAG, registry_repo::etag(&b.digest))
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .header(header::CACHE_CONTROL, "private, no-store")
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_LENGTH, b.range.end - b.range.start);
            if partial {
                builder = builder.header(
                    header::CONTENT_RANGE,
                    format!(
                        "bytes {}-{}/{}",
                        b.range.start,
                        b.range.end.saturating_sub(1),
                        b.total
                    ),
                );
            }
            builder
                .body(Body::from_stream(b.stream))
                .unwrap_or_default()
        }
        Err(e) => super::eco::envelope_response(&e, None),
    }
}
