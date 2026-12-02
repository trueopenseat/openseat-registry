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

/// `GET /oauth/callback?state=…&code=…`: finishes the sign-in, sets the
/// session cookie and returns to where the sign-in started. Any failure
/// is the identical `401` and no session.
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
    let mut resp = redirect(&done.return_to);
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
