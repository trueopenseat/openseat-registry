//! JWKS and compact JWS verification (RFC 7515, 7517, 7518) on `ring`.
//! Only asymmetric algorithms from the caller's allow-list are accepted;
//! `none` and every `HS*` are refused whatever the list says.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde_json::Value;

/// One public key of a JWKS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Jwk {
    pub kid: Option<String>,
    pub alg: Option<String>,
    pub key: Key,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// An uncompressed point (`0x04 || x || y`) on `crv`.
    Ec {
        crv: String,
        point: Vec<u8>,
    },
}

/// A key set; keys of other types or uses, and keys whose material is
/// missing or not base64url, are skipped (one bad published key must not
/// refuse every token).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

fn b64(v: &Value, name: &str) -> Result<Vec<u8>, String> {
    let s = v[name]
        .as_str()
        .ok_or_else(|| format!("key without `{name}`"))?;
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| format!("`{name}` is not base64url"))
}

impl Jwks {
    pub fn parse(doc: &Value) -> Result<Self, String> {
        let list = doc["keys"].as_array().ok_or("no `keys` array")?;
        let mut keys = Vec::new();
        for k in list {
            if k.get("use")
                .and_then(Value::as_str)
                .is_some_and(|u| u != "sig")
            {
                continue;
            }
            let key = match k["kty"].as_str() {
                Some("RSA") => {
                    let (Ok(n), Ok(e)) = (b64(k, "n"), b64(k, "e")) else {
                        continue;
                    };
                    Key::Rsa { n, e }
                }
                Some("EC") => {
                    let crv = k["crv"].as_str().unwrap_or("").to_owned();
                    let (Ok(x), Ok(y)) = (b64(k, "x"), b64(k, "y")) else {
                        continue;
                    };
                    let mut point = vec![4u8];
                    point.extend(x);
                    point.extend(y);
                    Key::Ec { crv, point }
                }
                _ => continue,
            };
            keys.push(Jwk {
                kid: k["kid"].as_str().map(str::to_owned),
                alg: k["alg"].as_str().map(str::to_owned),
                key,
            });
        }
        Ok(Self { keys })
    }

    /// Whether some key can verify a token under one of `algorithms`
    /// (never `none` or `HS*`): the check a federation rule makes at save.
    pub fn has_key_for(&self, algorithms: &[&str]) -> bool {
        algorithms.iter().any(|alg| {
            *alg != "none"
                && !alg.starts_with("HS")
                && verifier(alg).is_some_and(|(kty, _)| {
                    self.keys.iter().any(|k| {
                        let type_ok = match (&k.key, kty) {
                            (Key::Rsa { .. }, "RSA") => true,
                            (Key::Ec { crv, .. }, c) => crv == c,
                            _ => false,
                        };
                        type_ok && k.alg.as_deref().is_none_or(|a| a == *alg)
                    })
                })
        })
    }
}

/// The payload of a compact JWS, **unverified**: only for choosing which
/// keys to verify it with (its `iss`). `None` when it is not a JWS with a
/// JSON object payload.
pub fn peek_claims(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let (Some(_), Some(p), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let v: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
    v.is_object().then_some(v)
}

/// Why a JWS did not verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyError {
    Malformed(&'static str),
    /// The header's `alg` is not allowed.
    Algorithm(String),
    /// No key of the set fits the header's `kid` (a refetch may help).
    UnknownKey,
    BadSignature,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Malformed(m) => write!(f, "malformed token: {m}"),
            VerifyError::Algorithm(a) => write!(f, "algorithm {a} is not allowed"),
            VerifyError::UnknownKey => f.write_str("no key for the token's kid"),
            VerifyError::BadSignature => f.write_str("the signature does not verify"),
        }
    }
}

fn verifier(alg: &str) -> Option<(&'static str, &'static dyn signature::VerificationAlgorithm)> {
    Some(match alg {
        "RS256" => ("RSA", &signature::RSA_PKCS1_2048_8192_SHA256),
        "RS384" => ("RSA", &signature::RSA_PKCS1_2048_8192_SHA384),
        "RS512" => ("RSA", &signature::RSA_PKCS1_2048_8192_SHA512),
        "PS256" => ("RSA", &signature::RSA_PSS_2048_8192_SHA256),
        "ES256" => ("P-256", &signature::ECDSA_P256_SHA256_FIXED),
        "ES384" => ("P-384", &signature::ECDSA_P384_SHA384_FIXED),
        _ => return None,
    })
}

fn rsa_params(alg: &str) -> Option<&'static signature::RsaParameters> {
    Some(match alg {
        "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
        "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
        "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
        "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
        _ => return None,
    })
}

/// Verifies `token` (header.payload.signature) with a key of `keys` and
/// returns its payload as JSON.
pub fn verify(token: &str, keys: &Jwks, algorithms: &[&str]) -> Result<Value, VerifyError> {
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VerifyError::Malformed("not three parts"));
    };
    let decode = |x: &str| {
        URL_SAFE_NO_PAD
            .decode(x)
            .map_err(|_| VerifyError::Malformed("not base64url"))
    };
    let header: Value =
        serde_json::from_slice(&decode(h)?).map_err(|_| VerifyError::Malformed("header"))?;
    // RFC 7515 §4.1.11: no extension is understood here, so any `crit`
    // refuses the token.
    if header.get("crit").is_some() {
        return Err(VerifyError::Malformed("crit header"));
    }
    let alg = header["alg"].as_str().unwrap_or("").to_owned();
    if !algorithms.contains(&alg.as_str()) || alg == "none" || alg.starts_with("HS") {
        return Err(VerifyError::Algorithm(alg));
    }
    let (kty, _) = verifier(&alg).ok_or_else(|| VerifyError::Algorithm(alg.clone()))?;
    let kid = header["kid"].as_str();
    let fits = |k: &&Jwk| {
        let type_ok = match (&k.key, kty) {
            (Key::Rsa { .. }, "RSA") => true,
            (Key::Ec { crv, .. }, c) => crv == c,
            _ => false,
        };
        type_ok && k.alg.as_deref().is_none_or(|a| a == alg)
    };
    let candidates: Vec<&Jwk> = match kid {
        Some(kid) => keys
            .keys
            .iter()
            .filter(|k| k.kid.as_deref() == Some(kid))
            .filter(fits)
            .collect(),
        None => keys.keys.iter().filter(fits).collect(),
    };
    if candidates.is_empty() {
        return Err(VerifyError::UnknownKey);
    }
    let sig = decode(s)?;
    let payload = decode(p)?;
    let input = &token.as_bytes()[..h.len() + 1 + p.len()];
    let ok = candidates.iter().any(|k| match &k.key {
        Key::Rsa { n, e } => rsa_params(&alg).is_some_and(|params| {
            RsaPublicKeyComponents { n, e }
                .verify(params, input, &sig)
                .is_ok()
        }),
        Key::Ec { point, .. } => verifier(&alg)
            .is_some_and(|(_, v)| UnparsedPublicKey::new(v, point).verify(input, &sig).is_ok()),
    });
    if !ok {
        return Err(VerifyError::BadSignature);
    }
    serde_json::from_slice(&payload).map_err(|_| VerifyError::Malformed("payload"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair};
    use serde_json::json;

    const ALGS: &[&str] = &["RS256", "ES256"];

    fn b(x: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(x)
    }

    fn compact(header: &Value, payload: &Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        let input = format!(
            "{}.{}",
            b(header.to_string().as_bytes()),
            b(payload.to_string().as_bytes())
        );
        let sig = sign(input.as_bytes());
        format!("{input}.{}", b(&sig))
    }

    fn ec() -> (EcdsaKeyPair, Value) {
        let rng = SystemRandom::new();
        let pk8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            pk8.as_ref(),
            &rng,
        )
        .unwrap();
        let p = kp.public_key().as_ref();
        let jwk = json!({ "kty": "EC", "crv": "P-256", "kid": "ec1", "use": "sig",
                          "x": b(&p[1..33]), "y": b(&p[33..65]) });
        (kp, jwk)
    }

    fn rsa() -> (RsaKeyPair, Value) {
        let kp = RsaKeyPair::from_der(include_bytes!("testdata/rsa2048-test-only.der")).unwrap();
        let c: RsaPublicKeyComponents<Vec<u8>> = kp.public().into();
        let jwk =
            json!({ "kty": "RSA", "kid": "rsa1", "alg": "RS256", "n": b(&c.n), "e": b(&c.e) });
        (kp, jwk)
    }

    #[test]
    fn es256_and_rs256_verify_and_tampering_fails() {
        let (ek, ejwk) = ec();
        let (rk, rjwk) = rsa();
        let keys =
            Jwks::parse(&json!({ "keys": [ejwk, rjwk, { "kty": "oct", "k": "AA" }] })).unwrap();
        assert_eq!(keys.keys.len(), 2);
        let claims = json!({ "sub": "u1" });
        let rng = SystemRandom::new();
        let es = compact(&json!({ "alg": "ES256", "kid": "ec1" }), &claims, |m| {
            ek.sign(&rng, m).unwrap().as_ref().to_vec()
        });
        assert_eq!(verify(&es, &keys, ALGS), Ok(claims.clone()));
        let rs = compact(&json!({ "alg": "RS256", "kid": "rsa1" }), &claims, |m| {
            let mut sig = vec![0; rk.public().modulus_len()];
            rk.sign(&signature::RSA_PKCS1_SHA256, &rng, m, &mut sig)
                .unwrap();
            sig
        });
        assert_eq!(verify(&rs, &keys, ALGS), Ok(claims.clone()));
        // A changed payload under the same signature.
        let mut parts: Vec<&str> = rs.split('.').collect();
        let other = b(json!({ "sub": "admin" }).to_string().as_bytes());
        parts[1] = &other;
        assert_eq!(
            verify(&parts.join("."), &keys, ALGS),
            Err(VerifyError::BadSignature)
        );
        // RS256 is refused when only ES256 is allowed.
        assert!(matches!(
            verify(&rs, &keys, &["ES256"]),
            Err(VerifyError::Algorithm(_))
        ));
        // A kid nobody published.
        let unknown = compact(&json!({ "alg": "ES256", "kid": "ec9" }), &claims, |m| {
            ek.sign(&rng, m).unwrap().as_ref().to_vec()
        });
        assert_eq!(verify(&unknown, &keys, ALGS), Err(VerifyError::UnknownKey));
        // Signed by another key under a published kid.
        let (other_key, _) = ec();
        let forged = compact(&json!({ "alg": "ES256", "kid": "ec1" }), &claims, |m| {
            other_key.sign(&rng, m).unwrap().as_ref().to_vec()
        });
        assert_eq!(verify(&forged, &keys, ALGS), Err(VerifyError::BadSignature));
        // A critical extension is never understood.
        let crit = compact(
            &json!({ "alg": "ES256", "kid": "ec1", "crit": ["exp"], "exp": 1 }),
            &claims,
            |m| ek.sign(&rng, m).unwrap().as_ref().to_vec(),
        );
        assert_eq!(
            verify(&crit, &keys, ALGS),
            Err(VerifyError::Malformed("crit header"))
        );
    }

    #[test]
    fn a_malformed_key_is_skipped_not_fatal() {
        let (ek, ejwk) = ec();
        let keys = Jwks::parse(&json!({ "keys": [
            { "kty": "RSA", "kid": "x5c-only", "x5c": ["MIIB"] },
            { "kty": "EC", "crv": "P-256", "kid": "bad", "x": "!!", "y": "AA" },
            ejwk,
        ] }))
        .unwrap();
        assert_eq!(keys.keys.len(), 1);
        let rng = SystemRandom::new();
        let claims = json!({ "sub": "u1" });
        let es = compact(&json!({ "alg": "ES256", "kid": "ec1" }), &claims, |m| {
            ek.sign(&rng, m).unwrap().as_ref().to_vec()
        });
        assert_eq!(verify(&es, &keys, ALGS), Ok(claims));
        assert!(Jwks::parse(&json!({ "nokeys": [] })).is_err());
    }

    #[test]
    fn none_and_hmac_are_never_accepted() {
        let (_, ejwk) = ec();
        let keys = Jwks::parse(&json!({ "keys": [ejwk] })).unwrap();
        for alg in ["none", "HS256"] {
            let t = compact(&json!({ "alg": alg }), &json!({ "sub": "x" }), |_| {
                Vec::new()
            });
            assert!(
                matches!(
                    verify(&t, &keys, &[alg, "ES256"]),
                    Err(VerifyError::Algorithm(_))
                ),
                "{alg}"
            );
        }
        for bad in ["", "a.b", "a.b.c.d", "!.!.!"] {
            assert!(
                matches!(verify(bad, &keys, ALGS), Err(VerifyError::Malformed(_))),
                "{bad}"
            );
        }
    }
}
