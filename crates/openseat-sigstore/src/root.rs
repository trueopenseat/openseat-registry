//! A Sigstore trust root (`trusted_root.json`, the
//! `dev.sigstore.trustroot.v1.TrustedRoot` JSON form): Fulcio certificate
//! authorities, Rekor transparency logs and CT logs, each with the period
//! it is trusted for.

use crate::cert::SigAlg;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The trust root media types this release reads (review F12): a root of
/// another version is refused, not read under 0.1's meaning.
pub const MEDIA_TYPES: &[&str] = &["application/vnd.dev.sigstore.trustedroot+json;version=0.1"];

/// A period, in seconds since the epoch; `end` open when absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Validity {
    pub start: i64,
    pub end: Option<i64>,
}

impl Validity {
    pub fn contains(&self, t: i64) -> bool {
        t >= self.start && self.end.is_none_or(|e| t <= e)
    }
}

/// A certificate authority: its chain, leaf-most first, root last.
#[derive(Clone, Debug)]
pub struct Authority {
    pub chain: Vec<Vec<u8>>,
    pub valid: Validity,
}

/// A log (Rekor or CT): its key id, DER SubjectPublicKeyInfo, the
/// signature algorithm its `keyDetails` names, its base URL and period.
#[derive(Clone, Debug)]
pub struct Log {
    pub key_id: Vec<u8>,
    pub spki: Vec<u8>,
    pub alg: SigAlg,
    pub base_url: String,
    pub valid: Validity,
}

impl Log {
    /// A log whose id is the SHA-256 of its DER key: RFC 6962 CT logs and
    /// Rekor v1 (review F26). Rekor v2 logs (C2SP key ids, `log2025-1`)
    /// are not, and never vouch for a v1 entry.
    pub fn is_v1(&self) -> bool {
        Sha256::digest(&self.spki).as_slice() == self.key_id.as_slice()
    }

    /// The host of the log's base URL: a Rekor v1 checkpoint's origin is
    /// `<host> - <tree id>` and its signature line names `<host>`.
    pub fn host(&self) -> &str {
        let u = self
            .base_url
            .strip_prefix("https://")
            .or_else(|| self.base_url.strip_prefix("http://"))
            .unwrap_or(&self.base_url);
        u.split('/').next().unwrap_or_default()
    }
}

#[derive(Clone, Debug)]
pub struct TrustRoot {
    pub authorities: Vec<Authority>,
    pub tlogs: Vec<Log>,
    pub ctlogs: Vec<Log>,
}

/// The Sigstore public-good trust root as pinned in this release: read
/// from `tuf-repo-cdn.sigstore.dev` on 2026-12-21 (sha256
/// `6494e21e…0b66`). An operator replaces it with
/// `[attestations] trusted_root`.
pub const PUBLIC_GOOD: &str = include_str!("../data/trusted_root.json");

/// When [`PUBLIC_GOOD`] was read (2026-12-21T00:00:00Z), in seconds since
/// the epoch: the start of its age (decision D5, the root-age gauge).
pub const PUBLIC_GOOD_PINNED_AT: i64 = 1_797_811_200;

fn validity(v: &Value) -> Result<Validity, String> {
    let start = v["start"]
        .as_str()
        .and_then(crate::der::rfc3339)
        .ok_or("a validFor without a start")?;
    let end = match v["end"].as_str() {
        None => None,
        Some(e) => Some(crate::der::rfc3339(e).ok_or("a validFor end that is not a time")?),
    };
    Ok(Validity { start, end })
}

fn b64(v: &Value, what: &str) -> Result<Vec<u8>, String> {
    v.as_str()
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(|| format!("{what} is not base64"))
}

/// The logs of a list; a log whose `keyDetails` this release does not
/// verify with is left out (not trusted), and one whose `hashAlgorithm`
/// is not SHA2_256 too (RFC 9162 trees are SHA-256 here).
fn logs(v: &Value) -> Result<Vec<Log>, String> {
    let mut out = Vec::new();
    for l in v.as_array().into_iter().flatten() {
        let spki = b64(&l["publicKey"]["rawBytes"], "publicKey.rawBytes")?;
        let valid = validity(&l["publicKey"]["validFor"])?;
        let key_id = b64(&l["logId"]["keyId"], "logId.keyId")?;
        let Some(alg) = l["publicKey"]["keyDetails"]
            .as_str()
            .and_then(SigAlg::from_key_details)
        else {
            continue;
        };
        if l["hashAlgorithm"] != "SHA2_256" {
            continue;
        }
        // The key must be the kind `keyDetails` says.
        if crate::cert::spki_key(&spki).is_none_or(|k| k.kind != alg.key_kind()) {
            return Err(format!(
                "a log key is not the {} key its keyDetails names",
                l["publicKey"]["keyDetails"]
            ));
        }
        out.push(Log {
            key_id,
            spki,
            alg,
            base_url: l["baseUrl"].as_str().unwrap_or_default().to_owned(),
            valid,
        });
    }
    Ok(out)
}

impl TrustRoot {
    /// The pinned public-good root; an error (never an empty root) if the
    /// embedded copy does not load, so the start fails (review F13).
    pub fn public_good() -> Result<Self, String> {
        Self::from_json(PUBLIC_GOOD.as_bytes())
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let v: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let media = v["mediaType"].as_str().unwrap_or_default();
        if !MEDIA_TYPES.contains(&media) {
            return Err(format!(
                "the trust root's mediaType `{media}` is not one this release reads"
            ));
        }
        let mut authorities = Vec::new();
        for ca in v["certificateAuthorities"].as_array().into_iter().flatten() {
            let mut chain = Vec::new();
            for c in ca["certChain"]["certificates"]
                .as_array()
                .into_iter()
                .flatten()
            {
                chain.push(b64(&c["rawBytes"], "certificate rawBytes")?);
            }
            if chain.is_empty() {
                return Err("a certificate authority without certificates".into());
            }
            authorities.push(Authority {
                chain,
                valid: validity(&ca["validFor"])?,
            });
        }
        let root = TrustRoot {
            authorities,
            tlogs: logs(&v["tlogs"])?,
            ctlogs: logs(&v["ctlogs"])?,
        };
        if root.authorities.is_empty() || root.tlogs.is_empty() || root.ctlogs.is_empty() {
            return Err("a trust root needs a certificate authority, a tlog and a ctlog".into());
        }
        Ok(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> Value {
        serde_json::from_str(PUBLIC_GOOD).unwrap()
    }

    #[test]
    fn the_embedded_root_loads_with_typed_keys() {
        let r = TrustRoot::public_good().unwrap();
        // rekor.sigstore.dev (v1) and log2025-1 (v2, Ed25519).
        assert_eq!(r.tlogs.len(), 2);
        let v1: Vec<_> = r.tlogs.iter().filter(|l| l.is_v1()).collect();
        assert_eq!(v1.len(), 1);
        assert_eq!(v1[0].host(), "rekor.sigstore.dev");
        assert_eq!(v1[0].alg, SigAlg::EcdsaP256Sha256);
        assert!(
            r.tlogs
                .iter()
                .any(|l| l.alg == SigAlg::Ed25519 && !l.is_v1())
        );
    }

    #[test]
    fn a_root_of_another_version_or_with_mismatched_keys_is_refused() {
        let mut v = root();
        v["mediaType"] = Value::from("application/vnd.dev.sigstore.trustedroot+json;version=0.9");
        assert!(TrustRoot::from_json(v.to_string().as_bytes()).is_err());
        // An ECDSA key that says it is Ed25519.
        let mut v = root();
        v["tlogs"][0]["publicKey"]["keyDetails"] = Value::from("PKIX_ED25519");
        assert!(TrustRoot::from_json(v.to_string().as_bytes()).is_err());
        // A log of a key or hash this release does not verify is not
        // trusted (left out); with none left the root does not load.
        let mut v = root();
        for l in v["tlogs"].as_array_mut().unwrap() {
            l["hashAlgorithm"] = Value::from("SHA2_384");
        }
        assert!(TrustRoot::from_json(v.to_string().as_bytes()).is_err());
        let mut v = root();
        v["ctlogs"][1]["publicKey"]["keyDetails"] = Value::from("PKIX_ECDSA_P521_SHA_512");
        let r = TrustRoot::from_json(v.to_string().as_bytes()).unwrap();
        assert_eq!(r.ctlogs.len(), 1);
    }
}
