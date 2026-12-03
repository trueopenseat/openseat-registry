//! HTTP to proxy upstreams. `ureq` (rustls with ring, platform roots, as
//! the CLI) runs on tokio's blocking pool; file bodies stream back through
//! a bounded channel, so a large file never sits in memory whole.

use bytes::Bytes;
use registry_blob::ByteStream;
use registry_types::{Error, RegistryCode, Result};
use std::io::Read;
use std::time::Duration;

/// How long an upstream may take to answer.
const TIMEOUT: Duration = Duration::from_secs(60);
/// How long a whole body may take (a large file on a slow link).
const BODY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const CHUNK: usize = 64 << 10;

/// An HTTP client for upstreams.
#[derive(Clone)]
pub struct Upstream {
    agent: ureq::Agent,
}

impl Default for Upstream {
    fn default() -> Self {
        Self::new()
    }
}

/// Where an upstream URL points, for error details: scheme, host and path,
/// never a query (which may carry a token).
pub fn redact(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or("").to_owned()
}

pub fn unreachable(url: &str, why: impl std::fmt::Display) -> Error {
    tracing::warn!(upstream = %redact(url), error = %why, "upstream request failed");
    Error::new(
        RegistryCode::ProxyUpstreamUnreachable,
        "the upstream did not answer as expected",
    )
    .with_detail(serde_json::json!({ "upstream": redact(url) }))
}

/// Resolves `href` against the URL of the document that held it.
pub fn resolve(doc_url: &str, href: &str) -> String {
    if href.starts_with("http://") || href.starts_with("https://") {
        return href.to_owned();
    }
    let scheme_end = doc_url.find("://").map_or(0, |i| i + 3);
    let origin_end = doc_url[scheme_end..]
        .find('/')
        .map_or(doc_url.len(), |i| scheme_end + i);
    if let Some(rest) = href.strip_prefix("//") {
        let scheme = &doc_url[..scheme_end];
        return format!("{scheme}{rest}");
    }
    if href.starts_with('/') {
        return format!("{}{href}", &doc_url[..origin_end]);
    }
    let path = redact(doc_url);
    let dir = match path.rfind('/') {
        Some(i) if i >= origin_end => &path[..=i],
        _ => return format!("{}/{href}", &doc_url[..origin_end]),
    };
    format!("{dir}{href}")
}

impl Upstream {
    pub fn new() -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(std::sync::Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .http_status_as_error(false)
            .max_redirects(5)
            .timeout_connect(Some(Duration::from_secs(10)))
            .timeout_recv_response(Some(TIMEOUT))
            .timeout_recv_body(Some(BODY_TIMEOUT))
            .user_agent("openseat-registry")
            .build()
            .into();
        Self { agent }
    }

    /// GETs a document of at most `max` bytes, with `accept` as its
    /// `Accept` header when given. `None` when the upstream
    /// says it has none (404 or 410).
    pub async fn get_doc(
        &self,
        url: &str,
        max: u64,
        accept: Option<&str>,
    ) -> Result<Option<Vec<u8>>> {
        let agent = self.agent.clone();
        let target = url.to_owned();
        let accept = accept.map(str::to_owned);
        tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>> {
            let mut req = agent.get(&target);
            if let Some(a) = &accept {
                req = req.header("accept", a);
            }
            let mut resp = req.call().map_err(|e| unreachable(&target, e))?;
            let status = resp.status().as_u16();
            if status == 404 || status == 410 {
                return Ok(None);
            }
            if !(200..300).contains(&status) {
                return Err(unreachable(&target, format!("status {status}")));
            }
            let mut body = Vec::new();
            resp.body_mut()
                .as_reader()
                .take(max.saturating_add(1))
                .read_to_end(&mut body)
                .map_err(|e| unreachable(&target, e))?;
            if u64::try_from(body.len()).unwrap_or(u64::MAX) > max {
                return Err(unreachable(&target, "the document is too large"));
            }
            Ok(Some(body))
        })
        .await
        .map_err(|e| unreachable(url, e))?
    }

    /// GETs a file and streams its body. Fails before the first byte on
    /// any status but 2xx.
    pub async fn get_stream(&self, url: &str) -> Result<(ByteStream, Option<u64>)> {
        let agent = self.agent.clone();
        let target = url.to_owned();
        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<Result<Option<u64>>>();
        let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(8);
        tokio::task::spawn_blocking(move || {
            let resp = match agent.get(&target).call() {
                Ok(r) => r,
                Err(e) => {
                    let _ = head_tx.send(Err(unreachable(&target, e)));
                    return;
                }
            };
            let status = resp.status().as_u16();
            if !(200..300).contains(&status) {
                let _ = head_tx.send(Err(unreachable(&target, format!("status {status}"))));
                return;
            }
            let length = resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok());
            if head_tx.send(Ok(length)).is_err() {
                return;
            }
            let mut reader = resp.into_body().into_reader();
            let mut buf = vec![0u8; CHUNK];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => {
                        if tx
                            .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                            .is_err()
                        {
                            // The reader went away: stop downloading.
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = tx.blocking_send(Err(e));
                        return;
                    }
                }
            }
        });
        let length = head_rx.await.map_err(|e| unreachable(url, e))??;
        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        Ok((Box::pin(stream), length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hrefs_resolve_against_their_document() {
        let doc = "http://up:8/default/stubs/simple/demo/";
        assert_eq!(resolve(doc, "https://cdn/x.tgz"), "https://cdn/x.tgz");
        assert_eq!(
            resolve(doc, "/default/stubs/files/demo/1/demo-1.tar.gz"),
            "http://up:8/default/stubs/files/demo/1/demo-1.tar.gz"
        );
        assert_eq!(
            resolve(doc, "../../files/x"),
            "http://up:8/default/stubs/simple/demo/../../files/x"
        );
        assert_eq!(resolve(doc, "//cdn/y"), "http://cdn/y");
        assert_eq!(resolve("http://up:8", "x"), "http://up:8/x");
        assert_eq!(redact("http://up/a?token=s#f"), "http://up/a");
    }
}
