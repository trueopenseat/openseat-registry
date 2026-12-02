//! Opaque `osr_` tokens (spine AD-15, AD-24; tokens-federation.yaml
//! `x-token`): 256 random bits from the OS, base64url without padding,
//! behind the `osr_` prefix. Only the lowercase hex SHA-256 of the whole
//! string is stored; logs and listings show [`hint`] only.
//!
//! Product-neutral: the Hub reuses this crate once `openseat-common`
//! publishes (OQ-9).

use base64::Engine;
use sha2::{Digest as _, Sha256};

/// Every token starts with this.
pub const PREFIX: &str = "osr_";

/// The shortest and longest body [`well_formed`] accepts. Tokens this
/// crate makes have 43 characters; an operator's bootstrap token file
/// (E01 AD-43) may hold any body of at least 32.
pub const MIN_BODY: usize = 32;
pub const MAX_BODY: usize = 128;

/// Why a token could not be made.
#[derive(Debug)]
pub struct NoRandomness(pub String);

impl std::fmt::Display for NoRandomness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no randomness for a token: {}", self.0)
    }
}

impl std::error::Error for NoRandomness {}

/// A new token: `osr_` and 32 random bytes as base64url (43 characters).
pub fn generate() -> Result<String, NoRandomness> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| NoRandomness(e.to_string()))?;
    Ok(format!(
        "{PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    ))
}

/// Whether `text` has the form of a token: the prefix, then
/// [`MIN_BODY`]–[`MAX_BODY`] base64url characters.
pub fn well_formed(text: &str) -> bool {
    text.strip_prefix(PREFIX).is_some_and(|body| {
        (MIN_BODY..=MAX_BODY).contains(&body.len())
            && body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// Whether `text` may be a credential at all: the prefix, then 32–512
/// visible ASCII characters. Looser than [`well_formed`] on purpose: an
/// operator's E01 bootstrap token file (AD-43) was only required to hold
/// the prefix and 32 characters, and an upgraded install must keep its
/// access. Anything else is malformed without a lookup.
pub fn plausible(text: &str) -> bool {
    text.strip_prefix(PREFIX).is_some_and(|body| {
        (MIN_BODY..=512).contains(&body.len()) && body.bytes().all(|b| b.is_ascii_graphic())
    })
}

/// Lowercase hex SHA-256 of the whole token (prefix included): the only
/// form a token is stored in.
pub fn hash(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// How a token is shown after its creation: `osr_…<last4>`.
pub fn hint(token: &str) -> String {
    let tail: String = token
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{PREFIX}…{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_have_the_contract_form() {
        let a = generate().unwrap();
        let b = generate().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), PREFIX.len() + 43);
        assert!(well_formed(&a), "{a}");
        assert!(
            a[PREFIX.len()..]
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        );
    }

    #[test]
    fn the_format_check_refuses_what_is_not_a_token() {
        assert!(well_formed("osr_testtesttesttesttesttesttesttesttesttest"));
        for bad in [
            "",
            "osr_",
            "osr_short",
            "xyz_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "osr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=",
            "osr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa aaaa",
            "OSR_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(!well_formed(bad), "{bad:?}");
        }
        assert!(!well_formed(&format!("osr_{}", "a".repeat(129))));
        // An operator's bootstrap token may hold other visible characters.
        assert!(plausible("osr_my.operator+token/with:marks-123456"));
        assert!(!plausible("osr_short"));
        assert!(!plausible(
            "osr_has a space in it, so it is no token at all"
        ));
        assert!(!plausible("Bearer osr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn hash_and_hint() {
        assert_eq!(
            hash("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_ne!(hash("osr_x"), hash("osr_y"));
        assert_eq!(hint("osr_abcdefgh1234"), "osr_…1234");
    }
}
