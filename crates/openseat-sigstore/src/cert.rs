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
/// Fulcio's source repository identifier (GitHub `repository_id`,
/// GitLab `project_id`).
pub const OID_SOURCE_REPOSITORY_IDENTIFIER: &str = "1.3.6.1.4.1.57264.1.15";
/// Fulcio's source repository owner identifier (GitHub
/// `repository_owner_id`, GitLab `namespace_id`).
pub const OID_SOURCE_REPOSITORY_OWNER_IDENTIFIER: &str = "1.3.6.1.4.1.57264.1.17";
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

/// A signature algorithm: the key kind and the hash it signs with (a
/// trust root's `keyDetails`, an SCT's TLS SignatureAndHashAlgorithm).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigAlg {
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    Ed25519,
    RsaPkcs1Sha256,
}

impl SigAlg {
    /// The key kind the algorithm takes.
    pub fn key_kind(self) -> KeyKind {
        match self {
            SigAlg::EcdsaP256Sha256 => KeyKind::P256,
            SigAlg::EcdsaP384Sha384 => KeyKind::P384,
            SigAlg::Ed25519 => KeyKind::Ed25519,
            SigAlg::RsaPkcs1Sha256 => KeyKind::Rsa,
        }
    }

    /// The algorithm of a trust root's `keyDetails` (protobuf-specs
    /// `PublicKeyDetails`); `None` for one this crate does not verify.
    pub fn from_key_details(s: &str) -> Option<Self> {
        Some(match s {
            "PKIX_ECDSA_P256_SHA_256" => SigAlg::EcdsaP256Sha256,
            "PKIX_ECDSA_P384_SHA_384" => SigAlg::EcdsaP384Sha384,
            "PKIX_ED25519" => SigAlg::Ed25519,
            "PKIX_RSA_PKCS1V15_2048_SHA256"
            | "PKIX_RSA_PKCS1V15_3072_SHA256"
            | "PKIX_RSA_PKCS1V15_4096_SHA256" => SigAlg::RsaPkcs1Sha256,
            _ => return None,
        })
    }

    /// RFC 5246 7.4.1.4.1 `SignatureAndHashAlgorithm` as an SCT carries
    /// it (hash, signature); Ed25519 is RFC 8446's `ed25519` (0x0807).
    pub fn tls_code(self) -> [u8; 2] {
        match self {
            SigAlg::EcdsaP256Sha256 => [4, 3],
            SigAlg::EcdsaP384Sha384 => [5, 3],
            SigAlg::Ed25519 => [8, 7],
            SigAlg::RsaPkcs1Sha256 => [4, 1],
        }
    }

    /// The algorithm a leaf key of `kind` signs with (Sigstore: P-256
    /// with SHA-256, P-384 with SHA-384).
    pub fn for_key(kind: KeyKind) -> Self {
        match kind {
            KeyKind::P256 => SigAlg::EcdsaP256Sha256,
            KeyKind::P384 => SigAlg::EcdsaP384Sha384,
            KeyKind::Ed25519 => SigAlg::Ed25519,
            KeyKind::Rsa => SigAlg::RsaPkcs1Sha256,
        }
    }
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
    /// Reads a certificate strictly (review F14, F27): exactly
    /// `tbsCertificate, signatureAlgorithm, signature`, the inner and outer
    /// algorithms equal, every extension once, `critical` DER-encoded
    /// (`TRUE` only: DER omits the default), so this reading cannot differ
    /// from webpki's of the same bytes.
    pub fn parse(der: &'a [u8]) -> Option<Self> {
        let (cert, rest) = der::expect(der, der::SEQUENCE)?;
        if !rest.is_empty() {
            return None;
        }
        let outer = der::children(cert.value)?;
        let [tbs, outer_alg, sig] = outer.as_slice() else {
            return None;
        };
        if tbs.tag != der::SEQUENCE
            || outer_alg.tag != der::SEQUENCE
            || sig.tag != der::BIT_STRING
            || sig.value.first() != Some(&0)
        {
            return None;
        }
        let tbs = *tbs;
        let mut parts = der::children(tbs.value)?.into_iter();
        // Exactly X.509 v3 (`[0] INTEGER 2`): extensions need it, and an
        // unread version is where readers differ (ADR-006 parser
        // agreement found it).
        if parts.next()?.raw != [0xa0, 0x03, der::INTEGER, 0x01, 0x02] {
            return None;
        }
        let _serial = parts.next().filter(|t| t.tag == der::INTEGER)?;
        let alg = parts.next().filter(|t| t.tag == der::SEQUENCE)?;
        if alg.raw != outer_alg.raw {
            return None;
        }
        let issuer = parts.next().filter(|t| name_ok(t))?;
        let validity = parts.next().filter(|t| t.tag == der::SEQUENCE)?;
        let subject = parts.next().filter(|t| name_ok(t))?;
        let spki = parts.next().filter(|t| spki_ok(t))?;
        let times = der::children(validity.value)?;
        let (not_before, not_after) = match times.as_slice() {
            [a, b] => (der::time(a)?, der::time(b)?),
            _ => return None,
        };
        let mut extensions: Vec<Extension<'a>> = Vec::new();
        let mut seen_exts = false;
        for t in parts {
            match t.tag {
                // issuerUniqueID, subjectUniqueID.
                0x81 | 0x82 => continue,
                0xa3 if !seen_exts => seen_exts = true,
                _ => return None,
            }
            let (list, rest) = der::expect(t.value, der::SEQUENCE)?;
            if !rest.is_empty() {
                return None;
            }
            for e in der::children(list.value)? {
                if e.tag != der::SEQUENCE {
                    return None;
                }
                let f = der::children(e.value)?;
                let (oid, critical, value) = match f.as_slice() {
                    [o, v] => (o, false, v),
                    [o, c, v] if c.tag == der::BOOLEAN && c.value == [0xff] => (o, true, v),
                    _ => return None,
                };
                if oid.tag != der::OID || value.tag != der::OCTET_STRING {
                    return None;
                }
                if extensions.iter().any(|x| x.oid == oid.value) {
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

/// Whether `t` is an RFC 5280 `Name`: a SEQUENCE of non-empty SETs of
/// `SEQUENCE { OID, value }` (ADR-006 parser agreement: an issuer is
/// compared by its bytes, so it must be read as every reader reads it).
fn name_ok(t: &Tlv<'_>) -> bool {
    if t.tag != der::SEQUENCE {
        return false;
    }
    let Some(rdns) = der::children(t.value) else {
        return false;
    };
    rdns.iter().all(|rdn| {
        rdn.tag == der::SET
            && der::children(rdn.value).is_some_and(|atvs| {
                !atvs.is_empty()
                    && atvs.iter().all(|a| {
                        a.tag == der::SEQUENCE
                            && der::children(a.value).is_some_and(
                                |f| matches!(f.as_slice(), [oid, _] if oid.tag == der::OID),
                            )
                    })
            })
    })
}

/// Whether `t` is a `SubjectPublicKeyInfo`: `SEQUENCE { SEQUENCE { OID,
/// params? }, BIT STRING }` (ADR-006 parser agreement).
fn spki_ok(t: &Tlv<'_>) -> bool {
    t.tag == der::SEQUENCE
        && der::children(t.value).is_some_and(|f| match f.as_slice() {
            [alg, key] => {
                alg.tag == der::SEQUENCE
                    && key.tag == der::BIT_STRING
                    && key.value.first() == Some(&0)
                    && der::children(alg.value).is_some_and(
                        |a| matches!(a.as_slice(), [oid] | [oid, _] if oid.tag == der::OID),
                    )
            }
            _ => false,
        })
}

/// The key of a DER SubjectPublicKeyInfo, with nothing after any of its
/// parts (review F30).
pub fn spki_key(spki: &[u8]) -> Option<PublicKey<'_>> {
    let (seq, rest) = der::expect(spki, der::SEQUENCE)?;
    if !rest.is_empty() {
        return None;
    }
    let (alg, rest) = der::expect(seq.value, der::SEQUENCE)?;
    let (bits, rest) = der::expect(rest, der::BIT_STRING)?;
    if !rest.is_empty() {
        return None;
    }
    let (&unused, key) = bits.value.split_first()?;
    if unused != 0 {
        return None;
    }
    let (oid, params) = der::expect(alg.value, der::OID)?;
    let kind = if oid.value == der::oid(OID_EC_PUBLIC_KEY).as_slice() {
        let (curve, rest) = der::expect(params, der::OID)?;
        if !rest.is_empty() {
            return None;
        }
        if curve.value == der::oid(OID_P256).as_slice() {
            KeyKind::P256
        } else if curve.value == der::oid(OID_P384).as_slice() {
            KeyKind::P384
        } else {
            return None;
        }
    } else if oid.value == der::oid(OID_ED25519).as_slice() {
        // RFC 8410: the parameters are absent.
        if !params.is_empty() {
            return None;
        }
        KeyKind::Ed25519
    } else if oid.value == der::oid(OID_RSA).as_slice() {
        // RFC 3279: NULL parameters.
        if params != [0x05, 0x00] {
            return None;
        }
        KeyKind::Rsa
    } else {
        return None;
    };
    Some(PublicKey { kind, key })
}

/// Verifies `sig` over `msg` with `key` under `alg` (ECDSA in ASN.1 form);
/// false when the key is not of the algorithm's kind (review F12: a
/// trust root's key is used only with the algorithm it names).
pub fn verify_with(alg: SigAlg, key: &PublicKey<'_>, msg: &[u8], sig: &[u8]) -> bool {
    use ring::signature as s;
    if key.kind != alg.key_kind() {
        return false;
    }
    let ring_alg: &dyn s::VerificationAlgorithm = match alg {
        SigAlg::EcdsaP256Sha256 => &s::ECDSA_P256_SHA256_ASN1,
        SigAlg::EcdsaP384Sha384 => &s::ECDSA_P384_SHA384_ASN1,
        SigAlg::Ed25519 => &s::ED25519,
        SigAlg::RsaPkcs1Sha256 => &s::RSA_PKCS1_2048_8192_SHA256,
    };
    s::UnparsedPublicKey::new(ring_alg, key.key)
        .verify(msg, sig)
        .is_ok()
}

/// Verifies `sig` over `msg` with a leaf `key` (the algorithm its kind
/// signs with in Sigstore).
pub fn verify_signature(key: &PublicKey<'_>, msg: &[u8], sig: &[u8]) -> bool {
    verify_with(SigAlg::for_key(key.kind), key, msg, sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(tag: u8, v: &[u8]) -> Vec<u8> {
        der::encode(tag, v)
    }

    #[test]
    fn spki_with_trailing_bytes_is_refused() {
        let point = [4u8; 65];
        let mut good = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
        good.extend_from_slice(&point);
        assert_eq!(spki_key(&good).unwrap().kind, KeyKind::P256);
        // After the SPKI, after the BIT STRING, after the curve OID.
        let mut after = good.clone();
        after.push(0);
        assert!(spki_key(&after).is_none());
        let alg = tlv(
            der::SEQUENCE,
            &[
                tlv(der::OID, &der::oid(OID_EC_PUBLIC_KEY)),
                tlv(der::OID, &der::oid(OID_P256)),
            ]
            .concat(),
        );
        let mut bits = vec![0u8];
        bits.extend_from_slice(&point);
        let inner = [alg.clone(), tlv(der::BIT_STRING, &bits), vec![5, 0]].concat();
        assert!(spki_key(&tlv(der::SEQUENCE, &inner)).is_none());
        let junk_alg = tlv(
            der::SEQUENCE,
            &[
                tlv(der::OID, &der::oid(OID_EC_PUBLIC_KEY)),
                tlv(der::OID, &der::oid(OID_P256)),
                vec![5, 0],
            ]
            .concat(),
        );
        let inner = [junk_alg, tlv(der::BIT_STRING, &bits)].concat();
        assert!(spki_key(&tlv(der::SEQUENCE, &inner)).is_none());
        let inner = [alg, tlv(der::BIT_STRING, &bits)].concat();
        assert!(spki_key(&tlv(der::SEQUENCE, &inner)).is_some());
    }

    #[test]
    fn a_key_is_used_only_with_its_algorithm() {
        let k = PublicKey {
            kind: KeyKind::P256,
            key: &[4u8; 65],
        };
        assert!(!verify_with(SigAlg::Ed25519, &k, b"m", b"s"));
        assert_eq!(SigAlg::from_key_details("PKIX_ECDSA_P521_SHA_512"), None);
        assert_eq!(
            SigAlg::from_key_details("PKIX_ED25519").map(SigAlg::tls_code),
            Some([8, 7])
        );
    }
}
