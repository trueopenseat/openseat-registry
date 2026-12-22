//! The reserved `oauth` segment (spine AD-14; oauth-token-exchange.yaml):
//! console sign-in (`/login`, `/callback`, `/logout`; AD-51), the RFC 8693
//! token exchange (`/token`) and RFC 7009 revocation (`/revoke`; AD-55).
//! `/token` and `/revoke` answer OAuth errors in the RFC 6749 §5.2 shape,
//! with the precise `auth.*` code in `X-OpenSeat-Error`.

use super::{ApiError, SESSION_COOKIE, SIGNIN_COOKIE, State, caller, cookie, not_found};
use axum::Router;
use axum::extract::{Query, Request, State as St};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use registry_store::{IdentityRepo, NewEvent, Outbox, StoreError};
use registry_types::event::{self as ev, subject};
use std::collections::HashMap;

pub fn router() -> Router<State> {
    Router::new()
        .route("/oauth/login", get(login))
        .route("/oauth/callback", get(callback))
        .route("/oauth/logout", post(logout))
        .route("/oauth/token", post(token))
        .route("/oauth/revoke", post(revoke))
        .route(
            "/oauth/julia/refresh",
            get(julia_refresh).post(julia_refresh),
        )
}

/// How long a `julia_access` token lives (story 9.1): Pkg refreshes when
/// `auth.toml` has less than ten minutes left, so well past that.
pub const JULIA_ACCESS_TTL_MS: i64 = 60 * 60 * 1000;

/// `GET /oauth/julia/refresh` (story 9.1; E09 R4): the `refresh_url` of a
/// Julia depot's `auth.toml`. Pkg sends the refresh token as a Bearer
/// token and replaces `auth.toml` with the answer, so the answer is a
/// whole `auth.toml`: a new access token with `expires_at` and
/// `expires_in`, and the refresh token and URL it came with. A refresh
/// token that is revoked, expired or unknown, or a token of another kind,
/// gets the one `401`.
async fn julia_refresh(St(state): St<State>, req: Request) -> Response {
    let now = state.clock.now();
    let ip = super::eco::source_ip(&state, &req);
    if let Some(wait) = state.exchange_limit.check(&ip, now) {
        let mut resp = super::eco::envelope_response(
            &registry_types::Error::new(
                registry_types::RegistryCode::RequestRateLimited,
                "too many token requests from this address; retry later",
            ),
            None,
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(wait));
        return resp;
    }
    let auth = req
        .headers()
        .get(header::AUTHORIZATION)
        .map(HeaderValue::as_bytes);
    let (refresh, principal) = match state.auth.julia_refresh(auth, now).await {
        Ok(found) => found,
        Err(e) => return super::eco::envelope_response(&e, None),
    };
    let presented = auth
        .and_then(registry_auth::authn::credential)
        .unwrap_or_default();
    let expires_at = match refresh.expires_at {
        Some(e) => e.min(now.saturating_add(JULIA_ACCESS_TTL_MS)),
        None => now.saturating_add(JULIA_ACCESS_TTL_MS),
    };
    let value = match openseat_token::generate() {
        Ok(v) => v,
        Err(e) => {
            return ApiError(registry_types::Error::new(
                registry_types::RegistryCode::StoreUnavailable,
                e.to_string(),
            ))
            .into_response();
        }
    };
    let row = registry_store::TokenRow {
        id: registry_types::id::RowId::new(),
        created_at: now,
        kind: registry_auth::authn::kinds::JULIA_ACCESS.to_owned(),
        name: refresh.name.clone(),
        hash: openseat_token::hash(&value),
        hint: openseat_token::hint(&value),
        grants: refresh.grants.clone(),
        owner_kind: "token".to_owned(),
        owner_id: Some(refresh.id.to_string()),
        expires_at: Some(expires_at),
        revoked_at: None,
        revoked_by_kind: None,
        revoked_by_id: None,
        created_by_kind: principal.kind.as_str().to_owned(),
        created_by_id: principal.id.clone(),
        fed_issuer: None,
        fed_subject: None,
        fed_jti: None,
        fed_claims: None,
        fed_binding: None,
    };
    let mut ob = Outbox::new();
    ob.event(NewEvent::new(
        ev::TOKEN_ISSUED,
        &principal,
        subject::TOKEN,
        row.id,
        serde_json::json!({
            "kind": row.kind,
            "name": row.name,
            "hint": row.hint,
            "owner": { "kind": "token", "id": row.owner_id },
            "grants": row.grants,
            "expires_at": expires_at,
            "federated": null,
            "via": "julia_refresh",
        }),
    ));
    if let Err(e) = state.store.insert_token(&row, ob, now).await {
        return ApiError(e.into()).into_response();
    }
    let expires_in = (expires_at - now) / 1000;
    let body = format!(
        "access_token = \"{value}\"\nexpires_at = {}\nexpires_in = {expires_in}\nrefresh_token = \"{presented}\"\nrefresh_url = \"{}\"\n",
        expires_at / 1000,
        super::identity::julia_refresh_url(state.repos.public_url()),
    );
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/toml; charset=utf-8"),
    );
    resp
}

/// The largest `/oauth/*` form read.
const MAX_FORM: usize = 64 * 1024;

/// An RFC 6749 §5.2 error response.
fn oauth_error(status: StatusCode, error: &str, code: &str, description: &str) -> Response {
    let body = serde_json::json!({ "error": error, "error_description": description });
    let mut resp = (status, axum::Json(body)).into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(code) {
        h.insert(super::eco::ERROR_HEADER, v);
    }
    resp
}

/// Decodes one `application/x-www-form-urlencoded` component (`+` is a
/// space, `%XX` a byte); `None` for a broken escape or non-UTF-8 text.
fn form_decode(text: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            b'+' => out.push(b' '),
            b'%' => {
                // Two hex digits exactly: `from_str_radix` alone also takes
                // a sign (`%+1`; review F12).
                let hex = text.get(i + 1..i + 3)?;
                if !hex.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                let h = std::str::from_utf8(hex).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// The pairs of a form body, in order (empty pieces skipped).
fn parse_form(body: &[u8]) -> Option<Vec<(String, String)>> {
    body.split(|b| *b == b'&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = match pair.iter().position(|b| *b == b'=') {
                Some(i) => (&pair[..i], &pair[i + 1..]),
                None => (pair, &pair[pair.len()..]),
            };
            Some((form_decode(k)?, form_decode(v)?))
        })
        .collect()
}

/// Reads an `application/x-www-form-urlencoded` body, in order.
async fn form(req: Request) -> Result<Vec<(String, String)>, Response> {
    let bad = |d: &str| {
        oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "auth.invalid_request",
            d,
        )
    };
    let form_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            v.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !form_type {
        return Err(bad("the body must be application/x-www-form-urlencoded"));
    }
    let bytes = axum::body::to_bytes(req.into_body(), MAX_FORM)
        .await
        .map_err(|_| bad("the body is too large"))?;
    parse_form(&bytes).ok_or_else(|| bad("the form is not valid UTF-8 form encoding"))
}

/// `POST /oauth/token` (RFC 8693): a federated OIDC token for a short-lived
/// `osr_` token. No client authentication: the subject token is the proof.
async fn token(St(state): St<State>, req: Request) -> Response {
    let now = state.clock.now();
    let ip = super::eco::source_ip(&state, &req);
    if let Some(wait) = state.exchange_limit.check(&ip, now) {
        let mut resp = oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "slow_down",
            "request.rate_limited",
            "too many token requests from this address; retry later",
        );
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(wait));
        return resp;
    }
    let params = match form(req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match state.federation.exchange(&params, now).await {
        Ok(m) => {
            let body = serde_json::json!({
                "access_token": m.access_token,
                "issued_token_type": registry_auth::federation::ACCESS_TOKEN_TYPE,
                "token_type": "Bearer",
                "expires_in": m.expires_in,
                "scope": m.scope,
            });
            let mut resp = (StatusCode::OK, axum::Json(body)).into_response();
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Err(e) => match e.unavailable {
            Some(err) => ApiError(err).into_response(),
            None => oauth_error(
                StatusCode::BAD_REQUEST,
                e.error,
                e.code.as_str(),
                &e.description,
            ),
        },
    }
}

/// `POST /oauth/revoke` (RFC 7009): the holder presents the token. The
/// answer is `200` whether or not it was a live token; a live one is
/// revoked with effect on the next request and `token.revoked` is
/// recorded with the token's own principal.
async fn revoke(St(state): St<State>, req: Request) -> Response {
    let params = match form(req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let tokens: Vec<&str> = params
        .iter()
        .filter(|(k, _)| k == "token")
        .map(|(_, v)| v.as_str())
        .collect();
    let [value] = tokens.as_slice() else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "auth.invalid_request",
            "one token parameter is required",
        );
    };
    let now = state.clock.now();
    let bearer = format!("Bearer {value}");
    let resolved = state.auth.resolve(Some(bearer.as_bytes()), now).await;
    let row = match state
        .store
        .token_by_hash(&openseat_token::hash(value))
        .await
    {
        Ok(r) => r,
        Err(e) => return ApiError(e.into()).into_response(),
    };
    let (principal, row) = match (resolved, row) {
        (Ok(c), Some(row)) => (c.principal, row),
        // A live Julia refresh token is never a caller (story 9.1), but
        // its holder may revoke it.
        (Err(_), Some(row)) if row.kind == registry_auth::authn::kinds::JULIA_REFRESH => {
            match state.auth.julia_refresh(Some(bearer.as_bytes()), now).await {
                Ok((_, p)) => (p, row),
                Err(_) => return StatusCode::OK.into_response(),
            }
        }
        // Garbage, expired, revoked (a disabled rule's tokens are revoked
        // with it), or the bootstrap admin token (revoked by replacing its
        // file): a silent 200.
        _ => return StatusCode::OK.into_response(),
    };
    let mut ob = Outbox::new();
    ob.event(NewEvent::new(
        ev::TOKEN_REVOKED,
        &principal,
        subject::TOKEN,
        row.id,
        serde_json::json!({ "kind": row.kind, "hint": row.hint, "via": "oauth_revoke" }),
    ));
    match state.store.revoke_token(row.id, &principal, ob, now).await {
        Ok(_) | Err(StoreError::NotFound) => StatusCode::OK.into_response(),
        Err(e) => ApiError(e.into()).into_response(),
    }
}

fn redirect(to: &str) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `GET /oauth/login?return_to=…`: to the IdP (code + PKCE S256). The
/// browser keeps the sign-in's `state` in the sign-in cookie, which the
/// callback must present (login CSRF, AD-51). `SameSite=Lax`: the IdP's
/// redirect back is a cross-site top-level navigation. A sign-in started
/// later in the same browser replaces it.
async fn login(
    St(state): St<State>,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let Some(signin) = &state.signin else {
        return Err(ApiError(not_found("route")));
    };
    let started = signin
        .start(q.get("return_to").map(String::as_str), state.clock.now())
        .await?;
    let mut resp = redirect(&started.url);
    let max_age = (signin.settings().login_ttl / 1000).max(1);
    let bind = format!(
        "{SIGNIN_COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}",
        started.state
    );
    if let Ok(v) = HeaderValue::from_str(&bind) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    Ok(resp)
}

/// Escapes text for an HTML attribute or element.
fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The page that ends a sign-in: it sends the browser on to `to` (a path
/// on this origin) from this origin, so that navigation is same-site and
/// carries the `SameSite=Strict` session cookie, which the IdP's
/// cross-site redirect chain would withhold (story 2.2 review F9). A meta
/// refresh, so no script runs; a link for browsers that ignore it.
fn continue_page(to: &str) -> Response {
    // Checked again where it is written into the page.
    let to = html_escape(&registry_auth::signin::safe_return(Some(to)));
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"refresh\" content=\"0;url={to}\">\
         <title>Signed in</title></head>\
         <body><p>Signed in. <a href=\"{to}\">Continue</a></p></body></html>\n"
    );
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

/// `GET /oauth/callback?state=…&code=…`: finishes the sign-in, sets the
/// session cookie and answers `200` with a page that continues to where
/// the sign-in started (see [`continue_page`]). Any failure is the
/// identical `401` and no session.
async fn callback(
    St(state): St<State>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let Some(signin) = &state.signin else {
        return Err(ApiError(not_found("route")));
    };
    let now = state.clock.now();
    let done = signin
        .complete(
            q.get("state").map(String::as_str).unwrap_or(""),
            cookie(&headers, SIGNIN_COOKIE),
            q.get("code").map(String::as_str),
            q.get("error").map(String::as_str),
            now,
        )
        .await?;
    let mut resp = continue_page(&done.return_to);
    let max_age = (done.expires_at - now).max(0) / 1000;
    let cookie = format!(
        "{SESSION_COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}",
        done.session
    );
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-osr_signin=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
        ),
    );
    Ok(resp)
}

/// `POST /oauth/logout`: ends the caller's session and clears the cookie
/// (`session.ended`); without a live session it only clears the cookie.
async fn logout(St(state): St<State>, headers: HeaderMap) -> Result<Response, ApiError> {
    if let (Some(signin), Ok(c)) = (&state.signin, caller(&state, &headers).await)
        && let (Some(sid), Some(uid)) = (c.session_id(), c.principal.id.as_deref())
    {
        signin.sign_out(sid, uid, state.clock.now()).await?;
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "__Host-osr_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        ),
    );
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_decode_in_order() {
        assert_eq!(
            parse_form(b"a=1&b=x+y%2Fz&&c=&d").unwrap(),
            [
                ("a".to_owned(), "1".to_owned()),
                ("b".to_owned(), "x y/z".to_owned()),
                ("c".to_owned(), String::new()),
                ("d".to_owned(), String::new()),
            ]
        );
        assert!(parse_form(b"a=%zz").is_none());
        assert!(parse_form(b"a=%2").is_none());
        assert!(parse_form(b"a=%ff").is_none());
    }

    #[test]
    fn the_continue_page_escapes_and_stays_on_this_origin() {
        assert_eq!(
            html_escape(r#"/a?b=1&c="<x>'"#),
            "/a?b=1&amp;c=&quot;&lt;x&gt;&#39;"
        );
        for (to, want) in [
            ("/ui/repos?x=1&y=2", "/ui/repos?x=1&amp;y=2"),
            ("https://evil.example/", "/ui/"),
            ("//evil.example/", "/ui/"),
            ("javascript:alert(1)", "/ui/"),
        ] {
            let resp = continue_page(to);
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
            let body = futures_util::FutureExt::now_or_never(axum::body::to_bytes(
                resp.into_body(),
                usize::MAX,
            ))
            .unwrap()
            .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(
                body.contains(&format!("content=\"0;url={want}\"")),
                "{to}: {body}"
            );
            assert!(body.contains(&format!("href=\"{want}\"")), "{to}: {body}");
        }
    }

    /// Review F12: a `%` escape is two hex digits, never a signed number.
    #[test]
    fn form_escapes_are_two_hex_digits() {
        assert_eq!(form_decode(b"a%2Fb+c").as_deref(), Some("a/b c"));
        assert_eq!(form_decode(b"%41%7a").as_deref(), Some("Az"));
        for bad in [&b"%+1"[..], b"%-0", b"%4", b"%zz", b"% 1", b"%"] {
            assert_eq!(form_decode(bad), None, "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(parse_form(b"token=%+1"), None);
    }
}
