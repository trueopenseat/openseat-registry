//! A Sigstore trust root (`trusted_root.json`, the
//! `dev.sigstore.trustroot.v1.TrustedRoot` JSON form): Fulcio certificate
//! authorities, Rekor transparency logs and CT logs, each with the period
//! it is trusted for.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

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

/// A log (Rekor or CT): its key id, DER SubjectPublicKeyInfo and period.
#[derive(Clone, Debug)]
pub struct Log {
    pub key_id: Vec<u8>,
    pub spki: Vec<u8>,
    pub valid: Validity,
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

fn logs(v: &Value) -> Result<Vec<Log>, String> {
    let mut out = Vec::new();
    for l in v.as_array().into_iter().flatten() {
        out.push(Log {
            key_id: b64(&l["logId"]["keyId"], "logId.keyId")?,
            spki: b64(&l["publicKey"]["rawBytes"], "publicKey.rawBytes")?,
            valid: validity(&l["publicKey"]["validFor"])?,
        });
    }
    Ok(out)
}

impl TrustRoot {
    pub fn public_good() -> Self {
        // A test pins that the embedded copy parses.
        Self::from_json(PUBLIC_GOOD.as_bytes()).unwrap_or(Self {
            authorities: Vec::new(),
            tlogs: Vec::new(),
            ctlogs: Vec::new(),
        })
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        let v: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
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
