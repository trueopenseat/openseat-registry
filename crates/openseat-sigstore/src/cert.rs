//! The parts of an X.509 certificate Sigstore verification reads.

use crate::der::{self, Tlv};

/// OID contents of the extensions read here.
pub const OID_SAN: &str = "2.5.29.17";
pub const OID_SCT_LIST: &str = "1.3.6.1.4.1.11129.2.4.2";
/// Fulcio's OIDC issuer, raw string (deprecated) and DER UTF8String.
pub const OID_FULCIO_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
pub const OID_FULCIO_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";
/// Fulcio's build signer URI (the workflow that signed, at its ref).
pub const OID_BUILD_SIGNER_URI: &str = "1.3.6.1.4.1.57264.1.9";
/// Fulcio's source repository URI.
pub const OID_SOURCE_REPOSITORY_URI: &str = "1.3.6.1.4.1.57264.1.12";
/// Fulcio's source repository ref.
pub const OID_SOURCE_REPOSITORY_REF: &str = "1.3.6.1.4.1.57264.1.14";
/// Fulcio's build config URI (the top-level workflow, at its ref).
pub const OID_BUILD_CONFIG_URI: &str = "1.3.6.1.4.1.57264.1.18";
pub const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub const OID_P256: &str = "1.2.840.10045.3.1.7";
pub const OID_P384: &str = "1.3.132.0.34";
pub const OID_ED25519: &str = "1.3.101.112";
pub const OID_RSA: &str = "1.2.840.113549.1.1.1";

/// One extension: its OID contents, whether critical, its value.
#[derive(Clone, Debug)]
pub struct Extension<'a> {
    pub oid: &'a [u8],
    pub critical: bool,
    pub value: &'a [u8],
}

/// The key kinds this crate verifies with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    P256,
    P384,
    Ed25519,
    Rsa,
}

/// A parsed public key: its kind and the bytes `ring` takes.
#[derive(Clone, Debug)]
pub struct PublicKey<'a> {
    pub kind: KeyKind,
    pub key: &'a [u8],
}

/// A certificate's fields as read from its DER.
#[derive(Clone, Debug)]
pub struct Cert<'a> {
    pub der: &'a [u8],
    pub tbs: Tlv<'a>,
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub not_before: i64,
    pub not_after: i64,
    /// The whole SubjectPublicKeyInfo element.
    pub spki: &'a [u8],
    pub extensions: Vec<Extension<'a>>,
}

impl<'a> Cert<'a> {
    pub fn parse(der: &'a [u8]) -> Option<Self> {
        let (cert, rest) = der::expect(der, der::SEQUENCE)?;
        if !rest.is_empty() {
            return None;
        }
        let (tbs, _) = der::expect(cert.value, der::SEQUENCE)?;
        let mut parts = der::children(tbs.value)?.into_iter().peekable();
        if parts.peek().is_some_and(|t| t.tag == 0xa0) {
            parts.next();
        }
        let _serial = parts.next().filter(|t| t.tag == der::INTEGER)?;
        let _alg = parts.next().filter(|t| t.tag == der::SEQUENCE)?;
        let issuer = parts.next().filter(|t| t.tag == der::SEQUENCE)?;
        let validity = parts.next().filter(|t| t.tag == der::SEQUENCE)?;
        let subject = parts.next().filter(|t| t.tag == der::SEQUENCE)?;
        let spki = parts.next().filter(|t| t.tag == der::SEQUENCE)?;
        let times = der::children(validity.value)?;
        let (not_before, not_after) = match times.as_slice() {
            [a, b] => (der::time(a)?, der::time(b)?),
            _ => return None,
        };
        let mut extensions = Vec::new();
        for t in parts {
            if t.tag != 0xa3 {
                continue;
            }
            let (list, _) = der::expect(t.value, der::SEQUENCE)?;
            for e in der::children(list.value)? {
                let f = der::children(e.value)?;
                let (oid, critical, value) = match f.as_slice() {
                    [o, v] => (o, false, v),
                    [o, c, v] if c.tag == der::BOOLEAN => (o, c.value == [0xff], v),
                    _ => return None,
                };
                if oid.tag != der::OID || value.tag != der::OCTET_STRING {
                    return None;
                }
                extensions.push(Extension {
                    oid: oid.value,
                    critical,
                    value: value.value,
                });
            }
        }
        Some(Cert {
            der,
            tbs,
            issuer: issuer.raw,
            subject: subject.raw,
            not_before,
            not_after,
            spki: spki.raw,
            extensions,
        })
    }

    pub fn extension(&self, dotted: &str) -> Option<&Extension<'a>> {
        let want = der::oid(dotted);
        self.extensions.iter().find(|e| e.oid == want.as_slice())
    }

    /// A Fulcio claim extension as text: the v2 form is a DER
    /// UTF8String, the deprecated v1 issuer is the raw string.
    pub fn claim(&self, dotted: &str) -> Option<String> {
        let e = self.extension(dotted)?;
        if dotted == OID_FULCIO_ISSUER_V1 {
            return String::from_utf8(e.value.to_vec()).ok();
        }
        let (t, rest) = der::expect(e.value, der::UTF8_STRING)?;
        if !rest.is_empty() {
            return None;
        }
        String::from_utf8(t.value.to_vec()).ok()
    }

    /// The OIDC issuer Fulcio recorded.
    pub fn oidc_issuer(&self) -> Option<String> {
        self.claim(OID_FULCIO_ISSUER_V2)
            .or_else(|| self.claim(OID_FULCIO_ISSUER_V1))
    }

    /// The subject alternative names that are URIs or emails.
    pub fn san(&self) -> Vec<String> {
        let Some(e) = self.extension(OID_SAN) else {
            return Vec::new();
        };
        let Some((seq, _)) = der::expect(e.value, der::SEQUENCE) else {
            return Vec::new();
        };
        der::children(seq.value)
            .unwrap_or_default()
            .into_iter()
            // [1] rfc822Name, [6] uniformResourceIdentifier (implicit).
            .filter(|g| g.tag == 0x81 || g.tag == 0x86)
            .filter_map(|g| String::from_utf8(g.value.to_vec()).ok())
            .collect()
    }

    pub fn public_key(&self) -> Option<PublicKey<'a>> {
        spki_key(self.spki)
    }

    /// The TBSCertificate with the embedded SCT list removed: what the CT
    /// log signed for the precertificate (RFC 6962 3.2).
    pub fn tbs_without_sct(&self) -> Option<Vec<u8>> {
        let sct = der::oid(OID_SCT_LIST);
        let mut body = Vec::new();
        for t in der::children(self.tbs.value)? {
            if t.tag != 0xa3 {
                body.extend_from_slice(t.raw);
                continue;
            }
            let (list, _) = der::expect(t.value, der::SEQUENCE)?;
            let mut exts = Vec::new();
            for e in der::children(list.value)? {
                let (oid, _) = der::expect(e.value, der::OID)?;
                if oid.value != sct.as_slice() {
                    exts.extend_from_slice(e.raw);
                }
            }
            if !exts.is_empty() {
                body.extend(der::encode(0xa3, &der::encode(der::SEQUENCE, &exts)));
            }
        }
        Some(der::encode(der::SEQUENCE, &body))
    }
}

/// The key of a DER SubjectPublicKeyInfo.
pub fn spki_key(spki: &[u8]) -> Option<PublicKey<'_>> {
    let (seq, _) = der::expect(spki, der::SEQUENCE)?;
    let (alg, rest) = der::expect(seq.value, der::SEQUENCE)?;
    let (bits, _) = der::expect(rest, der::BIT_STRING)?;
    let (&unused, key) = bits.value.split_first()?;
    if unused != 0 {
        return None;
    }
    let (oid, params) = der::expect(alg.value, der::OID)?;
    let kind = if oid.value == der::oid(OID_EC_PUBLIC_KEY).as_slice() {
        let (curve, _) = der::expect(params, der::OID)?;
        if curve.value == der::oid(OID_P256).as_slice() {
            KeyKind::P256
        } else if curve.value == der::oid(OID_P384).as_slice() {
            KeyKind::P384
        } else {
            return None;
        }
    } else if oid.value == der::oid(OID_ED25519).as_slice() {
        KeyKind::Ed25519
    } else if oid.value == der::oid(OID_RSA).as_slice() {
        KeyKind::Rsa
    } else {
        return None;
    };
    Some(PublicKey { kind, key })
}

/// Verifies `sig` over `msg` with `key` (ECDSA in ASN.1 form, SHA-256 for
/// P-256 and SHA-384 for P-384; Ed25519; RSA PKCS#1 v1.5 SHA-256).
pub fn verify_signature(key: &PublicKey<'_>, msg: &[u8], sig: &[u8]) -> bool {
    use ring::signature as s;
    let alg: &dyn s::VerificationAlgorithm = match key.kind {
        KeyKind::P256 => &s::ECDSA_P256_SHA256_ASN1,
        KeyKind::P384 => &s::ECDSA_P384_SHA384_ASN1,
        KeyKind::Ed25519 => &s::ED25519,
        KeyKind::Rsa => &s::RSA_PKCS1_2048_8192_SHA256,
    };
    s::UnparsedPublicKey::new(alg, key.key)
        .verify(msg, sig)
        .is_ok()
}
