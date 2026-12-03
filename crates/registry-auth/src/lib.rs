//! Identity and access (E02; arch-epic-e02 AD-46..AD-50, AD-56).
//!
//! * [`grant`]: the `(action, resource)` grammar of tokens-federation.yaml
//!   `x-grammar`, and what a grant covers.
//! * [`role`]: the five roles as fixed grant expansions.
//! * [`caller`]: who is calling and what they may do on a [`Target`]:
//!   effective rights are the token's grants intersected with the owner's
//!   current rights, tested per request and never materialised.
//! * [`authn`]: the one credential resolver (Bearer, or Basic with the
//!   token as password and any username, or the console session cookie).
//!   A malformed, unknown, expired or revoked credential is a `401`, never
//!   anonymous access.
//! * [`signin`]: console sign-in through the organisation's OIDC IdP
//!   (authorization code + PKCE, hashed sessions, group-mapped roles).
//! * [`download_log`]: the group-commit download log writer and the
//!   anonymous download counts (AD-53).
//! * [`federation`]: federation rules checked at save, and the RFC 8693
//!   exchange of a CI job's OIDC token for a short-lived `osr_` token
//!   (AD-54, AD-55).
//!
//! Nothing here reads HTTP types or caches rights: the server hands over
//! the `Authorization` header's bytes (or the session cookie's value) and
//! gets a [`Caller`].

pub mod authn;
pub mod caller;
pub mod download_log;
pub mod federation;
pub mod grant;
pub mod role;
pub mod signin;

pub use authn::Authn;
pub use caller::{Caller, CallerKind, Rights, Target};
pub use grant::{Action, Grant, Resource};
pub use role::Role;

use registry_types::{Error, RegistryCode};

/// The one `401` (INV-7): the same code and message for every refused
/// credential and every private or missing path, never a detail.
pub fn unauthorized() -> Error {
    Error::new(
        RegistryCode::AuthUnauthorized,
        "this needs a valid credential",
    )
}

/// api-v1 `UserCreate.login`: `^[a-z0-9][a-z0-9._@-]{0,127}$`. A login
/// an IdP claim yields is held to it too (story 2.2 review F11).
pub fn valid_login(login: &str) -> bool {
    let b = login.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && matches!(b[0], b'a'..=b'z' | b'0'..=b'9')
        && b[1..]
            .iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'@' | b'-'))
}

/// `400 auth.invalid_grant`: a grant or binding breaks the grammar.
pub fn invalid_grant(field: &str, problem: &str) -> Error {
    Error::new(
        RegistryCode::AuthInvalidGrant,
        "the grant does not fit the grant grammar",
    )
    .with_detail(serde_json::json!({ "field": field, "problem": problem }))
}
