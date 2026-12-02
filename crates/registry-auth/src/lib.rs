//! Identity and access (E02; arch-epic-e02 AD-46..AD-50, AD-56).
//!
//! * [`grant`]: the `(action, resource)` grammar of tokens-federation.yaml
//!   `x-grammar`, and what a grant covers.
//! * [`role`]: the five roles as fixed grant expansions.
//! * [`caller`]: who is calling and what they may do on a [`Target`]:
//!   effective rights are the token's grants intersected with the owner's
//!   current rights, tested per request and never materialised.
//! * [`authn`]: the one credential resolver (Bearer, or Basic with the
//!   token as password and any username). A malformed, unknown, expired or
//!   revoked credential is a `401`, never anonymous access.
//!
//! Nothing here reads HTTP types or caches rights: the server hands over
//! the `Authorization` header's bytes and gets a [`Caller`].

pub mod authn;
pub mod caller;
pub mod grant;
pub mod role;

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

/// `400 auth.invalid_grant`: a grant or binding breaks the grammar.
pub fn invalid_grant(field: &str, problem: &str) -> Error {
    Error::new(
        RegistryCode::AuthInvalidGrant,
        "the grant does not fit the grant grammar",
    )
    .with_detail(serde_json::json!({ "field": field, "problem": problem }))
}
