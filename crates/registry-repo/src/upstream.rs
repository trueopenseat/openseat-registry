//! HTTP to proxy upstreams. `ureq` (rustls with ring, platform roots, as
//! the CLI) runs on tokio's blocking pool; file bodies stream back through
//! a bounded channel, so a large file never sits in memory whole.

use bytes::Bytes;
use registry_blob::ByteStream;
use registry_types::{Error, RegistryCode, Result};
use std::io::Read;
use std::time::{Duration, Instant};

/// How long an upstream may take to answer.
const TIMEOUT: Duration = Duration::from_secs(60);
/// How long a whole body may take (a large file on a slow link).
const BODY_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const CHUNK: usize = 64 << 10;

/// The most redirects one upstream request follows.
const MAX_HOPS: usize = 5;

/// An HTTP client for upstreams. Redirects are followed by hand so each
/// hop is checked as the first was ([`file_url_allowed`]): a hop on the
/// upstream's own origin goes out through `trusted`, any other through
/// `guarded`, whose resolver refuses a host with a loopback, private or
/// link-local address. The connection is made to the addresses that
/// resolver returned, never to a second lookup, so a name cannot pass
/// the check and then rebind to an internal address (D1).
#[derive(Clone)]
pub struct Upstream {
    trusted: ureq::Agent,
    guarded: ureq::Agent,
    /// Counts every request attempted (code review 10.2 F298).
    metrics: openseat_telemetry::Metrics,
}

/// A resolver that refuses a host any of whose addresses is internal
/// ([`internal`]). The operator's own HTTP proxy (`HTTPS_PROXY`), which
/// does the DNS for what it proxies, is exempt.
#[derive(Debug)]
pub struct GuardedResolver<R> {
    inner: R,
    exempt: Vec<String>,
}

impl<R: ureq::unversioned::resolver::Resolver> GuardedResolver<R> {
    pub fn new(inner: R, exempt: Vec<String>) -> Self {
        Self { inner, exempt }
    }
}

impl<R: ureq::unversioned::resolver::Resolver> ureq::unversioned::resolver::Resolver
    for GuardedResolver<R>
{
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> std::result::Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let addrs = self.inner.resolve(uri, config, timeout)?;
        let authority = uri
            .authority()
            .map(|a| a.as_str().to_ascii_lowercase())
            .unwrap_or_default();
        if self.exempt.contains(&authority) {
            return Ok(addrs);
        }
        if let Some(a) = addrs.iter().find(|a| internal(a.ip())) {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{authority} resolves to the internal address {}", a.ip()),
            )));
        }
        Ok(addrs)
    }
}

impl Default for Upstream {
    fn default() -> Self {
        Self::new()
    }
}

/// What an upstream said names a document's version (`ETag`,
/// `Last-Modified`), for a conditional GET.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

/// What a conditional GET of a document gave ([`Upstream::get_doc_if`]).
#[derive(Debug)]
pub enum CondDoc {
    /// 304: the document is as it was.
    NotModified,
    /// 404 or 410.
    Missing,
    Doc {
        body: Vec<u8>,
        validators: Validators,
    },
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

/// Removes `.` and `..` segments from the path of an absolute URL (RFC
/// 3986 §5.2.4); the query and fragment are kept as they are.
fn remove_dot_segments(url: &str) -> String {
    let scheme_end = url.find("://").map_or(0, |i| i + 3);
    let Some(path_start) = url[scheme_end..].find('/').map(|i| scheme_end + i) else {
        return url.to_owned();
    };
    let path_end = url[path_start..]
        .find(['?', '#'])
        .map_or(url.len(), |i| path_start + i);
    let mut out: Vec<&str> = Vec::new();
    let segments: Vec<&str> = url[path_start + 1..path_end].split('/').collect();
    let last = segments.len() - 1;
    for (i, seg) in segments.iter().enumerate() {
        match *seg {
            "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
        // A path ending in `.` or `..` names a directory.
        if i == last && (*seg == "." || *seg == "..") {
            out.push("");
        }
    }
    format!(
        "{}/{}{}",
        &url[..path_start],
        out.join("/"),
        &url[path_end..]
    )
}

/// Resolves `href` against the URL of the document that held it.
pub fn resolve(doc_url: &str, href: &str) -> String {
    remove_dot_segments(&resolve_raw(doc_url, href))
}

fn resolve_raw(doc_url: &str, href: &str) -> String {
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

/// `scheme://authority` of an http(s) URL, lowercased; `None` for any
/// other URL, or one carrying user info.
fn origin(url: &str) -> Option<(String, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some((scheme, authority.to_ascii_lowercase()))
}

/// Whether two http(s) URLs share scheme and authority (story 9.2: an
/// index document names indexes on its own upstream only).
pub fn same_origin(a: &str, b: &str) -> bool {
    matches!((origin(a), origin(b)), (Some(x), Some(y)) if x == y)
}

/// Whether an address is one an upstream page may not send the proxy to:
/// loopback, private, link-local, shared, unspecified, multicast or
/// broadcast.
fn internal(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..128).contains(&o[1]))
        }
        IpAddr::V6(v) => {
            let seg = v.segments();
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xffc0) == 0xfe80
                || v.to_ipv4_mapped().is_some_and(|m| internal(IpAddr::V4(m)))
        }
    }
}

/// Whether the proxy may fetch `file_url`, named by a document of the
/// upstream at `base` (the operator's choice, trusted). A file on the
/// upstream's own origin always may; one elsewhere only over https and
/// never at a loopback, private or link-local address or `localhost`: an
/// upstream page (or whoever altered it) must not steer the proxy at
/// internal services.
pub fn file_url_allowed(base: &str, file_url: &str) -> bool {
    let Some((scheme, authority)) = origin(file_url) else {
        return false;
    };
    if origin(base).is_some_and(|b| b == (scheme.clone(), authority.clone())) {
        return true;
    }
    if scheme != "https" {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((h, _)) => h,
            None => return false,
        },
        None => authority
            .rsplit_once(':')
            .map_or(authority.as_str(), |(h, _)| h),
    };
    let host = host.trim_end_matches('.');
    if host.is_empty() || host == "localhost" || host.ends_with(".localhost") {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !internal(ip);
    }
    // A numeric last label is read as an IPv4 address in some form
    // (`2130706433`, `0x7f.1`) by URL parsers: refuse what is not a plain
    // dotted address checked above.
    let last = host.rsplit('.').next().unwrap_or("");
    !(last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x"))
}

fn config() -> ureq::config::Config {
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .unversioned_rustls_crypto_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .http_status_as_error(false)
        // Followed by hand, hop by hop.
        .max_redirects(0)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(TIMEOUT))
        .timeout_recv_body(Some(BODY_TIMEOUT))
        .user_agent("openseat-registry")
        .build()
}

impl Upstream {
    pub fn new() -> Self {
        let config = config();
        let proxy = config.proxy().cloned();
        Self::build(
            config,
            proxy,
            ureq::unversioned::resolver::DefaultResolver::default(),
        )
    }

    /// An upstream client whose guarded agent resolves names with `inner`,
    /// and that uses no HTTP proxy (tests inject a resolver that maps a
    /// name to an internal address).
    pub fn with_resolver(inner: impl ureq::unversioned::resolver::Resolver) -> Self {
        let config = config();
        let config = ureq::config::Config::builder()
            .tls_config(config.tls_config().clone())
            .http_status_as_error(false)
            .max_redirects(0)
            .proxy(None)
            .build();
        Self::build(config, None, inner)
    }

    fn build(
        config: ureq::config::Config,
        proxy: Option<ureq::Proxy>,
        inner: impl ureq::unversioned::resolver::Resolver,
    ) -> Self {
        let exempt: Vec<String> = proxy
            .and_then(|p| p.uri().authority().map(|a| a.as_str().to_ascii_lowercase()))
            .into_iter()
            .collect();
        let guarded = ureq::Agent::with_parts(
            config.clone(),
            ureq::unversioned::transport::DefaultConnector::default(),
            GuardedResolver::new(inner, exempt),
        );
        Self {
            trusted: ureq::Agent::new_with_config(config),
            guarded,
            metrics: openseat_telemetry::Metrics::global(),
        }
    }

    /// This client, counting its requests on `metrics`
    /// (`registry.upstream.attempts`).
    #[must_use]
    pub fn with_metrics(mut self, metrics: openseat_telemetry::Metrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// GETs `url` for the upstream at `base`, following at most
    /// [`MAX_HOPS`] redirects; every hop must pass [`file_url_allowed`].
    /// The response and the URL that gave it.
    fn call(
        &self,
        base: &str,
        url: &str,
        accept: Option<&str>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        self.call_as(base, url, accept, false, &[], None)
    }

    /// [`Upstream::call`], as a HEAD when `head`, with the `extra`
    /// request headers, its body and every redirect done by `until`.
    fn call_as(
        &self,
        base: &str,
        url: &str,
        accept: Option<&str>,
        head: bool,
        extra: &[(&'static str, String)],
        until: Option<Instant>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        // Code review 10.2 F298: counted on entry, before the URL guard, so
        // a request the guard refuses is an attempt too.
        self.metrics.upstream_attempt();
        let mut target = url.to_owned();
        for _ in 0..=MAX_HOPS {
            if !file_url_allowed(base, &target) {
                return Err(unreachable(
                    &target,
                    "a URL off the upstream's origin that is not public https",
                ));
            }
            let agent = if origin(base).is_some() && origin(base) == origin(&target) {
                &self.trusted
            } else {
                &self.guarded
            };
            let mut req = if head {
                agent.head(&target)
            } else {
                agent.get(&target)
            };
            if let Some(a) = accept {
                req = req.header("accept", a);
            }
            for (k, v) in extra {
                req = req.header(*k, v.as_str());
            }
            if let Some(until) = until {
                let left = until.saturating_duration_since(Instant::now());
                let left = Some(left.max(Duration::from_millis(1)));
                req = req.config().timeout_global(left).build();
            }
            let resp = req.call().map_err(|e| unreachable(&target, e))?;
            if !resp.status().is_redirection() {
                return Ok(resp);
            }
            let Some(next) = resp.headers().get("location").and_then(|v| v.to_str().ok()) else {
                return Ok(resp);
            };
            target = resolve(&target, next);
        }
        Err(unreachable(url, "too many redirects"))
    }

    /// GETs a document of at most `max` bytes, with `accept` as its
    /// `Accept` header when given. `None` when the upstream
    /// says it has none (404 or 410).
    pub async fn get_doc(
        &self,
        base: &str,
        url: &str,
        max: u64,
        accept: Option<&str>,
    ) -> Result<Option<Vec<u8>>> {
        let this = self.clone();
        let base = base.to_owned();
        let target = url.to_owned();
        let accept = accept.map(str::to_owned);
        tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>> {
            let mut resp = this.call(&base, &target, accept.as_deref())?;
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

    /// [`Self::get_doc`] of an index that is alone in memory: all of it is
    /// here by `until`, whatever the upstream does; `held` is let go of
    /// when its bytes are; and it takes no more memory than it is large,
    /// and one part.
    pub(crate) async fn get_index(
        &self,
        base: &str,
        url: &str,
        max: u64,
        accept: Option<&str>,
        until: Instant,
        held: impl Send + 'static,
    ) -> Result<Option<Vec<u8>>> {
        const PART: usize = 1 << 20;
        let this = self.clone();
        let (base, target) = (base.to_owned(), url.to_owned());
        let accept = accept.map(str::to_owned);
        tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>> {
            let _held = held;
            let mut resp =
                this.call_as(&base, &target, accept.as_deref(), false, &[], Some(until))?;
            let status = resp.status().as_u16();
            if status == 404 || status == 410 {
                return Ok(None);
            }
            if !(200..300).contains(&status) {
                return Err(unreachable(&target, format!("status {status}")));
            }
            let mut body = Vec::new();
            let mut reader = resp.body_mut().as_reader().take(max.saturating_add(1));
            loop {
                body.reserve_exact(PART);
                let part = u64::try_from(PART).unwrap_or(u64::MAX);
                let read = reader.by_ref().take(part).read_to_end(&mut body);
                if read.map_err(|e| unreachable(&target, e))? < PART {
                    break;
                }
            }
            if u64::try_from(body.len()).unwrap_or(u64::MAX) > max {
                return Err(unreachable(&target, "the document is too large"));
            }
            Ok(Some(body))
        })
        .await
        .map_err(|e| unreachable(url, e))?
    }

    /// A conditional GET of a document of at most `max` bytes (E06 story
    /// 6.4, code review 6.4: an import source's binary index, read every
    /// hour): `If-None-Match` / `If-Modified-Since` from what an earlier
    /// read gave; [`CondDoc::NotModified`] on 304.
    pub async fn get_doc_if(
        &self,
        base: &str,
        url: &str,
        max: u64,
        known: Option<&Validators>,
    ) -> Result<CondDoc> {
        let this = self.clone();
        let base = base.to_owned();
        let target = url.to_owned();
        let mut extra: Vec<(&'static str, String)> = Vec::new();
        if let Some(v) = known {
            if let Some(e) = &v.etag {
                extra.push(("if-none-match", e.clone()));
            }
            if let Some(m) = &v.last_modified {
                extra.push(("if-modified-since", m.clone()));
            }
        }
        tokio::task::spawn_blocking(move || -> Result<CondDoc> {
            let mut resp = this.call_as(&base, &target, None, false, &extra, None)?;
            let status = resp.status().as_u16();
            match status {
                304 => return Ok(CondDoc::NotModified),
                404 | 410 => return Ok(CondDoc::Missing),
                200..=299 => {}
                _ => return Err(unreachable(&target, format!("status {status}"))),
            }
            let header = |name: &str| {
                resp.headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            let validators = Validators {
                etag: header("etag"),
                last_modified: header("last-modified"),
            };
            let mut body = Vec::new();
            resp.body_mut()
                .as_reader()
                .take(max.saturating_add(1))
                .read_to_end(&mut body)
                .map_err(|e| unreachable(&target, e))?;
            if u64::try_from(body.len()).unwrap_or(u64::MAX) > max {
                return Err(unreachable(&target, "the document is too large"));
            }
            Ok(CondDoc::Doc { body, validators })
        })
        .await
        .map_err(|e| unreachable(url, e))?
    }

    /// Whether the upstream at `base` has the file at `url`, by a HEAD
    /// (code review 9.2 F345): `false` when it says it has none (404 or
    /// 410); `true` on 2xx, and when it takes no HEAD (405, 501: the
    /// fetch finds out).
    pub async fn has_file(&self, base: &str, url: &str) -> Result<bool> {
        let this = self.clone();
        let base = base.to_owned();
        let target = url.to_owned();
        tokio::task::spawn_blocking(move || -> Result<bool> {
            let resp = this.call_as(&base, &target, None, true, &[], None)?;
            match resp.status().as_u16() {
                404 | 410 => Ok(false),
                200..=299 | 405 | 501 => Ok(true),
                status => Err(unreachable(&target, format!("status {status}"))),
            }
        })
        .await
        .map_err(|e| unreachable(url, e))?
    }

    /// GETs a file of the upstream at `base` and streams its body. Fails
    /// before the first byte on any status but 2xx.
    pub async fn get_stream(&self, base: &str, url: &str) -> Result<(ByteStream, Option<u64>)> {
        let this = self.clone();
        let base = base.to_owned();
        let target = url.to_owned();
        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<Result<Option<u64>>>();
        let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(8);
        tokio::task::spawn_blocking(move || {
            let resp = match this.call(&base, &target, None) {
                Ok(r) => r,
                Err(e) => {
                    let _ = head_tx.send(Err(e));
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
            resolve(doc, "../../files/x#sha256=a"),
            "http://up:8/default/stubs/files/x#sha256=a"
        );
        assert_eq!(
            resolve(doc, "./a/../b?x=../y"),
            "http://up:8/default/stubs/simple/demo/b?x=../y"
        );
        assert_eq!(resolve(doc, "../../../../../x"), "http://up:8/x");
        assert_eq!(resolve(doc, ".."), "http://up:8/default/stubs/simple/");
        assert_eq!(resolve(doc, "//cdn/y"), "http://cdn/y");
        assert_eq!(resolve("http://up:8", "x"), "http://up:8/x");
        assert_eq!(redact("http://up/a?token=s#f"), "http://up/a");
    }

    /// A plain HTTP server on `ip` answering every request with `reply`
    /// (status line and headers, then the body).
    fn serve(ip: &str, reply: impl Fn(u16) -> String + Send + 'static) -> u16 {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind((ip, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { return };
                let mut buf = [0u8; 4096];
                let _ = c.read(&mut buf);
                let _ = c.write_all(reply(port).as_bytes());
            }
        });
        port
    }

    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// Resolves every name to one address, as a rebinding DNS would.
    #[derive(Debug)]
    struct To(std::net::IpAddr);

    impl ureq::unversioned::resolver::Resolver for To {
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            _: &ureq::config::Config,
            _: ureq::unversioned::transport::NextTimeout,
        ) -> std::result::Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error>
        {
            let mut v = self.empty();
            v.push(std::net::SocketAddr::new(
                self.0,
                uri.port_u16().unwrap_or(80),
            ));
            Ok(v)
        }
    }

    /// D1: a name that resolves to an internal address is refused at the
    /// resolver, and the connection goes to the address it checked.
    #[test]
    fn the_guarded_resolver_refuses_internal_addresses() {
        let port = serve("127.0.0.1", |_| ok("internal"));
        let agent = |ip: &str| {
            let config = ureq::Agent::config_builder()
                .proxy(None)
                .http_status_as_error(false)
                .build();
            ureq::Agent::with_parts(
                config,
                ureq::unversioned::transport::DefaultConnector::default(),
                GuardedResolver::new(To(ip.parse().unwrap()), Vec::new()),
            )
        };
        let url = format!("http://rebind.test:{port}/");
        let e = agent("127.0.0.1").get(&url).call().unwrap_err();
        assert!(e.to_string().contains("internal address"), "{e}");
        for ip in ["10.1.2.3", "169.254.169.254", "::1", "fd00::1"] {
            let e = agent(ip).get(&url).call().unwrap_err();
            assert!(e.to_string().contains("internal address"), "{ip}: {e}");
        }
        // The operator's proxy is exempt.
        let config = ureq::Agent::config_builder().proxy(None).build();
        let exempt = ureq::Agent::with_parts(
            config,
            ureq::unversioned::transport::DefaultConnector::default(),
            GuardedResolver::new(
                To("127.0.0.1".parse().unwrap()),
                vec![format!("rebind.test:{port}")],
            ),
        );
        let mut r = exempt.get(&url).call().unwrap();
        assert_eq!(r.body_mut().read_to_string().unwrap(), "internal");
    }

    /// D1: every redirect hop is checked as the first request was.
    #[tokio::test]
    async fn redirect_hops_are_checked() {
        let inner = serve("127.0.0.2", |_| ok("secret"));
        let up = serve("127.0.0.1", move |_| {
            format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2:{inner}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        });
        let base = format!("http://127.0.0.1:{up}/simple");
        let u = Upstream::with_resolver(To("127.0.0.1".parse().unwrap()));
        let r = u
            .get_doc(&base, &format!("{base}/acme/"), 1 << 20, None)
            .await;
        assert!(r.is_err(), "followed a redirect inward: {r:?}");
        assert!(u.get_stream(&base, &format!("{base}/f.whl")).await.is_err());
        // A redirect on the upstream's own origin is followed.
        let same = serve("127.0.0.1", |p| {
            format!(
                "HTTP/1.1 301 Moved\r\nLocation: http://127.0.0.1:{p}/simple/acme/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
        });
        let base = format!("http://127.0.0.1:{same}/simple");
        let r = u
            .get_doc(&base, &format!("{base}/Acme/"), 1 << 20, None)
            .await;
        assert!(r.is_err(), "a redirect loop ends: {r:?}");
    }

    #[test]
    fn upstream_pages_cannot_send_the_proxy_inward() {
        let base = "http://127.0.0.1:8/simple";
        for ok in [
            "http://127.0.0.1:8/files/a.whl",
            "HTTP://127.0.0.1:8/x",
            "https://files.pythonhosted.org/packages/a.whl",
            "https://8.8.8.8/a.whl",
            "https://[2606:4700::1]/a",
        ] {
            assert!(file_url_allowed(base, ok), "{ok}");
        }
        for bad in [
            "http://files.pythonhosted.org/a.whl",
            "https://169.254.169.254/latest/meta-data",
            "https://127.0.0.2/x",
            "https://10.0.0.1/x",
            "https://192.168.1.1:8443/x",
            "https://100.64.0.1/x",
            "https://0.0.0.0/x",
            "https://localhost/x",
            "https://a.localhost./x",
            "https://[::1]/x",
            "https://[fd00::1]/x",
            "https://[fe80::1]/x",
            "https://[::ffff:127.0.0.1]/x",
            "https://2130706433/x",
            "https://0x7f.1/x",
            "https://user@files.example/x",
            "ftp://files.example/x",
            "http://127.0.0.1:9/x",
        ] {
            assert!(!file_url_allowed(base, bad), "{bad}");
        }
    }
}
