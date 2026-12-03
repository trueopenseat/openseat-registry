//! Console sign-in under the reserved `oauth` segment (spine AD-14;
//! oauth-token-exchange.yaml `/login`, `/callback`, `/logout`; AD-51).
//! `/oauth/token` and `/oauth/revoke` arrive with story 2.3.

use super::{ApiError, SESSION_COOKIE, SIGNIN_COOKIE, State, caller, cookie, not_found};
use axum::Router;
use axum::extract::{Query, State as St};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use std::collections::HashMap;

pub fn router() -> Router<State> {
    Router::new()
        .route("/oauth/login", get(login))
        .route("/oauth/callback", get(callback))
        .route("/oauth/logout", post(logout))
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
}
