//! Signed blob URLs (signed-blob-url.md; arch-epic E01 AD-34).
//!
//! The only read of a blob that does not go through `(org, repo, path) →
//! membership`: issued inside a leased job's payload, bound to one digest
//! and one job, expiring. `sig` is base64url (no padding) of
//! `HMAC-SHA256(key[kid], msg)` where `msg` is the four lines
//! `openseat-blob-url-v1`, `sha256:{hex}`, `{job}`, `{exp}` joined by `\n`.
//! Verification does the same work for every well-formed URL before any
//! lookup, so the answer reveals nothing about which digests exist.

use crate::ReadGrant;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use registry_types::{Digest, Error, Millis, RegistryCode, Result};
use sha2::Sha256;

/// The path prefix of signed blob URLs.
pub const PATH_PREFIX: &str = "/-/blobs/sha256/";

const VERSION_LINE: &str = "openseat-blob-url-v1";

/// The fewest key bytes accepted.
pub const MIN_KEY_BYTES: usize = 32;

/// One HMAC key.
#[derive(Clone)]
pub struct SigningKey {
    pub kid: String,
    key: Vec<u8>,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// A key of at least [`MIN_KEY_BYTES`] bytes.
    pub fn new(kid: &str, key: Vec<u8>) -> Result<Self> {
        let well_formed =
            kid.len() > 1 && kid.starts_with('k') && kid[1..].bytes().all(|b| b.is_ascii_digit());
        if !well_formed {
            return Err(Error::new(
                RegistryCode::ConfigInvalid,
                format!("`{kid}` is not a key id like k1"),
            ));
        }
        if key.len() < MIN_KEY_BYTES {
            return Err(Error::new(
                RegistryCode::ConfigInvalid,
                format!("the blob URL key {kid} is shorter than {MIN_KEY_BYTES} bytes"),
            ));
        }
        Ok(Self {
            kid: kid.to_owned(),
            key,
        })
    }

    /// Reads a key file: 64 or more hex characters (surrounding whitespace
    /// ignored).
    pub fn from_file_text(kid: &str, text: &str) -> Result<Self> {
        let key = hex::decode(text.trim()).map_err(|_| {
            Error::new(
                RegistryCode::ConfigInvalid,
                format!("the blob URL key {kid} is not hex"),
            )
        })?;
        Self::new(kid, key)
    }

    fn mac(&self, msg: &[u8]) -> Hmac<Sha256> {
        // An HMAC takes a key of any length.
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.key)
            .unwrap_or_else(|_| unreachable!("HMAC accepts every key length"));
        m.update(msg);
        m
    }
}

/// Signs with the first key and verifies with any (rotation: add the new
/// key first, keep the old one until every URL it signed has expired).
#[derive(Clone, Debug)]
pub struct Signer {
    keys: Vec<SigningKey>,
}

/// The four query parameters of a signed URL, as received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedQuery {
    pub job: String,
    pub exp: String,
    pub kid: String,
    pub sig: String,
}

impl SignedQuery {
    /// The parameters out of a query string; `None` unless all four are
    /// there (the URL then matches no route at all).
    pub fn parse(query: Option<&str>) -> Option<Self> {
        let (mut job, mut exp, mut kid, mut sig) = (None, None, None, None);
        for pair in query?.split('&') {
            // An empty pair (`a=1&&b=2`, a trailing `&`) or a parameter
            // with no value is not one of ours.
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let slot = match k {
                "job" => &mut job,
                "exp" => &mut exp,
                "kid" => &mut kid,
                "sig" => &mut sig,
                _ => continue,
            };
            *slot = Some(v.to_owned());
        }
        Some(Self {
            job: job?,
            exp: exp?,
            kid: kid?,
            sig: sig?,
        })
    }
}

fn message(hex: &str, job: &str, exp: &str) -> String {
    format!("{VERSION_LINE}\nsha256:{hex}\n{job}\n{exp}")
}

fn invalid() -> Error {
    Error::new(RegistryCode::BlobUrlInvalid, "the blob URL is not valid")
}

impl Signer {
    pub fn new(keys: Vec<SigningKey>) -> Result<Self> {
        if keys.is_empty() {
            return Err(Error::new(
                RegistryCode::ConfigInvalid,
                "at least one blob URL key is needed",
            ));
        }
        for (i, k) in keys.iter().enumerate() {
            if keys[..i].iter().any(|other| other.kid == k.kid) {
                // `verify` picks a key by kid: a second one would never be
                // tried, and its URLs would always fail.
                return Err(Error::new(
                    RegistryCode::ConfigInvalid,
                    "each blob URL key needs a kid of its own",
                )
                .with_detail(serde_json::json!({ "key": "blob_urls.keys.kid", "problem": format!("{} is listed twice", k.kid) })));
            }
        }
        Ok(Self { keys })
    }

    /// The query string `job=…&exp=…&kid=…&sig=…` for `digest`, valid until
    /// `exp` (ms since the epoch).
    pub fn query(&self, digest: Digest, job: &str, exp: Millis) -> String {
        let key = &self.keys[0];
        let exp = exp.to_string();
        let sig = key
            .mac(message(&digest.hex(), job, &exp).as_bytes())
            .finalize()
            .into_bytes();
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig);
        format!("job={job}&exp={exp}&kid={}&sig={sig}", key.kid)
    }

    /// The whole URL under `public_url`.
    pub fn url(&self, public_url: &str, digest: Digest, job: &str, exp: Millis) -> String {
        format!(
            "{}{PATH_PREFIX}{}?{}",
            public_url.trim_end_matches('/'),
            digest.hex(),
            self.query(digest, job, exp)
        )
    }

    /// Verifies a signed URL in the contract's order: signature (any
    /// listed key, constant-time) → `blob.url_invalid`; then expiry →
    /// `blob.url_expired`. Only then is a grant made.
    pub fn verify(&self, hex: &str, q: &SignedQuery, now: Millis) -> Result<ReadGrant> {
        let key = self
            .keys
            .iter()
            .find(|k| k.kid == q.kid)
            .ok_or_else(invalid)?;
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&q.sig)
            .map_err(|_| invalid())?;
        key.mac(message(hex, &q.job, &q.exp).as_bytes())
            .verify_slice(&sig)
            .map_err(|_| invalid())?;
        // Signed, so these were written by us; still parse defensively.
        let digest = Digest::from_hex(hex).ok_or_else(invalid)?;
        let exp: Millis = q.exp.parse().map_err(|_| invalid())?;
        if now > exp {
            return Err(Error::new(
                RegistryCode::BlobUrlExpired,
                "the blob URL has expired",
            ));
        }
        Ok(ReadGrant { digest })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> Signer {
        Signer::new(vec![SigningKey::new("k1", vec![7; 32]).unwrap()]).unwrap()
    }

    fn parts(url: &str) -> (String, SignedQuery) {
        let (path, query) = url.split_once('?').unwrap();
        let hex = path.rsplit('/').next().unwrap().to_owned();
        (hex, SignedQuery::parse(Some(query)).unwrap())
    }

    /// Fixed inputs give a fixed URL: a test vector other implementations
    /// (E03 adapters, E06 runners) can check themselves against.
    #[test]
    fn a_known_vector() {
        let d = Digest::from_bytes([1; 32]);
        let q = signer().query(d, "0190a0b0-0000-7000-8000-000000000001", 1_800_000_000_000);
        let msg = message(
            &d.hex(),
            "0190a0b0-0000-7000-8000-000000000001",
            "1800000000000",
        );
        assert_eq!(
            msg,
            format!(
                "openseat-blob-url-v1\nsha256:{}\n0190a0b0-0000-7000-8000-000000000001\n1800000000000",
                "01".repeat(32)
            )
        );
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&[7; 32]).unwrap();
        m.update(msg.as_bytes());
        let want =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(m.finalize().into_bytes());
        assert_eq!(
            q,
            format!("job=0190a0b0-0000-7000-8000-000000000001&exp=1800000000000&kid=k1&sig={want}")
        );
    }

    #[test]
    fn fresh_expired_and_altered_urls() {
        let s = signer();
        let d = Digest::from_bytes([9; 32]);
        let url = s.url("http://r/", d, "job-1", 1_000);
        assert!(url.starts_with("http://r/-/blobs/sha256/"));
        let (hex, q) = parts(&url);
        assert_eq!(s.verify(&hex, &q, 1_000).unwrap().digest(), d);
        assert_eq!(
            s.verify(&hex, &q, 1_001).unwrap_err().code,
            RegistryCode::BlobUrlExpired
        );
        // Any single character of hex, job or exp changed.
        let mut bad_hex = hex.clone().into_bytes();
        bad_hex[5] = if bad_hex[5] == b'a' { b'b' } else { b'a' };
        let bad_hex = String::from_utf8(bad_hex).unwrap();
        assert_eq!(
            s.verify(&bad_hex, &q, 0).unwrap_err().code,
            RegistryCode::BlobUrlInvalid
        );
        let mut q2 = q.clone();
        q2.job = "job-2".into();
        assert_eq!(
            s.verify(&hex, &q2, 0).unwrap_err().code,
            RegistryCode::BlobUrlInvalid
        );
        let mut q3 = q.clone();
        q3.exp = "9000".into();
        assert_eq!(
            s.verify(&hex, &q3, 0).unwrap_err().code,
            RegistryCode::BlobUrlInvalid
        );
        let mut q4 = q.clone();
        q4.kid = "k9".into();
        assert_eq!(
            s.verify(&hex, &q4, 0).unwrap_err().code,
            RegistryCode::BlobUrlInvalid
        );
        let mut q5 = q;
        q5.sig = "AAAA".into();
        assert_eq!(
            s.verify(&hex, &q5, 0).unwrap_err().code,
            RegistryCode::BlobUrlInvalid
        );
    }

    #[test]
    fn rotation_verifies_with_an_older_key() {
        let old = Signer::new(vec![SigningKey::new("k1", vec![1; 32]).unwrap()]).unwrap();
        let both = Signer::new(vec![
            SigningKey::new("k2", vec![2; 32]).unwrap(),
            SigningKey::new("k1", vec![1; 32]).unwrap(),
        ])
        .unwrap();
        let d = Digest::from_bytes([3; 32]);
        let (hex, q) = parts(&old.url("", d, "j", 10));
        assert!(both.verify(&hex, &q, 0).is_ok());
        assert!(both.query(d, "j", 10).contains("kid=k2"));
    }

    #[test]
    fn query_parsing_and_keys() {
        assert_eq!(SignedQuery::parse(None), None);
        assert_eq!(SignedQuery::parse(Some("job=a&exp=1&kid=k1")), None);
        assert!(SignedQuery::parse(Some("job=a&exp=1&kid=k1&sig=x&other=y")).is_some());
        let q = SignedQuery::parse(Some("job=a&&exp=1&kid=k1&flag&sig=x&")).unwrap();
        assert_eq!(
            (q.job.as_str(), q.sig.as_str()),
            ("a", "x"),
            "empty pairs and bare names are skipped"
        );
        let twice = Signer::new(vec![
            SigningKey::new("k1", vec![1; 32]).unwrap(),
            SigningKey::new("k1", vec![2; 32]).unwrap(),
        ]);
        assert_eq!(
            twice.err().unwrap().code,
            RegistryCode::ConfigInvalid,
            "duplicate kid"
        );
        assert!(SigningKey::new("k1", vec![0; 31]).is_err());
        assert!(SigningKey::new("key1", vec![0; 32]).is_err());
        assert!(SigningKey::from_file_text("k1", &format!("{}\n", "ab".repeat(32))).is_ok());
        assert!(SigningKey::from_file_text("k1", "not hex").is_err());
        assert!(Signer::new(vec![]).is_err());
    }
}
