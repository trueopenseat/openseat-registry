//! Sigstore bundles (the protobuf-specs JSON form npm provenance travels
//! in; E08 story 8.2) read as, and rebuilt from, the PEP 740 attestation
//! form [`crate::verify`] checks, so npm provenance goes through the one
//! verifier (ADR-006). Only what that form carries is taken: one leaf
//! certificate, one Rekor v1 entry and one DSSE signature over an in-toto
//! statement. A keyed bundle (`publicKey`: a registry's own publish
//! attestation), a message signature or an RFC 3161 timestamp is refused
//! as `unsupported`, and nothing the verifier did not check is kept.

use crate::{Failure, INTOTO_PAYLOAD_TYPE, fail, malformed, object, reason};
use serde_json::{Value, json};

/// The media type of the bundles [`to_bundle`] writes.
pub const BUNDLE_V03: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

/// The v0.2 bundle media type: the one that names its certificate as a
/// chain.
const BUNDLE_V02: &str = "application/vnd.dev.sigstore.bundle+json;version=0.2";

/// The bundle media types read: v0.2 and v0.3, in both spellings.
const MEDIA_TYPES: &[&str] = &[
    BUNDLE_V02,
    "application/vnd.dev.sigstore.bundle+json;version=0.3",
    BUNDLE_V03,
];

/// The most certificates a v0.2 chain may name (a leaf and its
/// authorities; Fulcio's chains have three).
const MAX_CHAIN: usize = 10;

fn unsupported(d: impl Into<String>) -> Failure {
    fail(reason::UNSUPPORTED, d)
}

/// An empty `timestampVerificationData` (`{}` or no RFC 3161 timestamp):
/// anything else asks for a time the verifier does not check.
fn no_timestamps(v: Option<&Value>) -> Result<(), Failure> {
    let Some(v) = v else { return Ok(()) };
    let o = object(v, "timestampVerificationData", &["rfc3161Timestamps"])?;
    match o.get("rfc3161Timestamps") {
        None => Ok(()),
        Some(Value::Array(a)) if a.is_empty() => Ok(()),
        Some(Value::Array(_)) => Err(unsupported(
            "RFC 3161 timestamps are not verified by this release",
        )),
        Some(_) => Err(malformed("rfc3161Timestamps is not a list")),
    }
}

/// The PEP 740 attestation object a Sigstore bundle carries, for
/// [`crate::verify`]. Fails with `malformed` for a bundle of another
/// shape and `unsupported` for one this release does not verify.
pub fn to_attestation(b: &Value) -> Result<Value, Failure> {
    let top = object(
        b,
        "the bundle",
        &[
            "mediaType",
            "verificationMaterial",
            "dsseEnvelope",
            "messageSignature",
        ],
    )?;
    let media = b["mediaType"].as_str().unwrap_or_default();
    if !MEDIA_TYPES.contains(&media) {
        return Err(unsupported(format!(
            "bundles of media type `{media}` are not verified by this release (v0.2 and v0.3 only)"
        )));
    }
    if top.contains_key("messageSignature") {
        return Err(unsupported(
            "message-signature bundles are not taken: npm provenance is a DSSE envelope",
        ));
    }
    let vm = &b["verificationMaterial"];
    let m = object(
        vm,
        "verificationMaterial",
        &[
            "certificate",
            "x509CertificateChain",
            "publicKey",
            "tlogEntries",
            "timestampVerificationData",
        ],
    )?;
    if m.contains_key("publicKey") {
        return Err(unsupported(
            "keyed bundles (a registry's publish attestation) are not taken; only Fulcio-certified provenance is",
        ));
    }
    no_timestamps(m.get("timestampVerificationData"))?;
    let leaf = match (m.get("certificate"), m.get("x509CertificateChain")) {
        (Some(c), None) => {
            object(c, "verificationMaterial.certificate", &["rawBytes"])?;
            c["rawBytes"].clone()
        }
        // A chain is v0.2's form only, as sigstore-js and sigstore-python
        // read bundles (code review 8.2 F120).
        (None, Some(_)) if media != BUNDLE_V02 => {
            return Err(malformed(
                "a v0.3 bundle names one certificate, not a chain",
            ));
        }
        (None, Some(chain)) => {
            object(
                chain,
                "verificationMaterial.x509CertificateChain",
                &["certificates"],
            )?;
            let certs = chain["certificates"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            if certs.is_empty() {
                return Err(malformed("the certificate chain is empty"));
            }
            if certs.len() > MAX_CHAIN {
                return Err(malformed(format!(
                    "the certificate chain names more than {MAX_CHAIN} certificates"
                )));
            }
            // Every entry is a certificate; the leaf comes first, and the
            // authorities after it are the trust root's to name, never
            // the bundle's.
            for c in certs {
                object(c, "a chain certificate", &["rawBytes"])?;
                if !c["rawBytes"].as_str().is_some_and(|t| !t.is_empty()) {
                    return Err(malformed("a chain certificate's rawBytes is not text"));
                }
            }
            certs[0]["rawBytes"].clone()
        }
        _ => {
            return Err(malformed(
                "the bundle names exactly one of certificate and x509CertificateChain",
            ));
        }
    };
    if !leaf.is_string() {
        return Err(malformed("the certificate's rawBytes is not text"));
    }
    let env = &b["dsseEnvelope"];
    object(
        env,
        "dsseEnvelope",
        &["payload", "payloadType", "signatures"],
    )?;
    if env["payloadType"] != INTOTO_PAYLOAD_TYPE {
        return Err(malformed(format!(
            "the envelope's payload type is not `{INTOTO_PAYLOAD_TYPE}`"
        )));
    }
    let sigs = env["signatures"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let [sig] = sigs else {
        return Err(malformed("the envelope holds exactly one signature"));
    };
    object(sig, "a DSSE signature", &["sig", "keyid"])?;
    match sig.get("keyid") {
        None => {}
        Some(Value::String(k)) if k.is_empty() => {}
        Some(_) => {
            return Err(unsupported(
                "a signature with a key id is a keyed signature; only Fulcio-certified provenance is taken",
            ));
        }
    }
    Ok(json!({
        "version": 1,
        "verification_material": {
            "certificate": leaf,
            "transparency_entries": vm["tlogEntries"].clone(),
        },
        "envelope": {
            "statement": env["payload"].clone(),
            "signature": sig["sig"].clone(),
        },
    }))
}

/// The Sigstore bundle (v0.3) of a verified attestation
/// ([`crate::Verified::attestation`]): the form npm's attestations
/// endpoint serves and `npm audit signatures` verifies.
pub fn to_bundle(att: &Value) -> Value {
    let vm = &att["verification_material"];
    json!({
        "mediaType": BUNDLE_V03,
        "verificationMaterial": {
            "certificate": { "rawBytes": vm["certificate"] },
            "tlogEntries": vm["transparency_entries"],
            "timestampVerificationData": { "rfc3161Timestamps": [] },
        },
        "dsseEnvelope": {
            "payload": att["envelope"]["statement"],
            "payloadType": INTOTO_PAYLOAD_TYPE,
            "signatures": [{ "sig": att["envelope"]["signature"], "keyid": "" }],
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn att() -> Value {
        json!({
            "version": 1,
            "verification_material": { "certificate": "Y2VydA==", "transparency_entries": [{"logIndex": "1"}] },
            "envelope": { "statement": "c3Q=", "signature": "c2ln" },
        })
    }

    #[test]
    fn a_bundle_and_an_attestation_round_trip() {
        let b = to_bundle(&att());
        assert_eq!(to_attestation(&b).unwrap(), att());
        // v0.2's chain form names the leaf first.
        let mut v2 = b.clone();
        v2["mediaType"] = json!("application/vnd.dev.sigstore.bundle+json;version=0.2");
        let vm = v2["verificationMaterial"].as_object_mut().unwrap();
        vm.remove("certificate");
        vm.insert(
            "x509CertificateChain".into(),
            json!({"certificates": [{"rawBytes": "Y2VydA=="}, {"rawBytes": "Y2E="}]}),
        );
        vm.remove("timestampVerificationData");
        assert_eq!(to_attestation(&v2).unwrap(), att());
    }

    #[test]
    fn what_the_verifier_does_not_check_is_refused() {
        let reason_of = |f: &dyn Fn(&mut Value)| {
            let mut b = to_bundle(&att());
            f(&mut b);
            to_attestation(&b).unwrap_err().reason
        };
        assert_eq!(
            reason_of(
                &|b| b["mediaType"] = json!("application/vnd.dev.sigstore.bundle+json;version=0.1")
            ),
            reason::UNSUPPORTED
        );
        assert_eq!(
            reason_of(&|b| b["verificationMaterial"]["publicKey"] = json!({"hint": "x"})),
            reason::UNSUPPORTED
        );
        assert_eq!(
            reason_of(
                &|b| b["verificationMaterial"]["timestampVerificationData"]["rfc3161Timestamps"] =
                    json!([{"signedTimestamp": "x"}])
            ),
            reason::UNSUPPORTED
        );
        assert_eq!(
            reason_of(&|b| b["dsseEnvelope"]["signatures"][0]["keyid"] = json!("SHA256:x")),
            reason::UNSUPPORTED
        );
        assert_eq!(
            reason_of(&|b| b["messageSignature"] = json!({})),
            reason::UNSUPPORTED
        );
        assert_eq!(
            reason_of(&|b| b["dsseEnvelope"]["payloadType"] = json!("text/plain")),
            reason::MALFORMED
        );
        assert_eq!(
            reason_of(&|b| {
                let s = b["dsseEnvelope"]["signatures"][0].clone();
                b["dsseEnvelope"]["signatures"] = json!([s.clone(), s]);
            }),
            reason::MALFORMED
        );
        assert_eq!(reason_of(&|b| b["extra"] = json!(1)), reason::MALFORMED);
        assert_eq!(
            reason_of(&|b| b["verificationMaterial"]["x509CertificateChain"] =
                json!({"certificates": []})),
            reason::MALFORMED
        );
    }

    /// Code review 8.2 F120: a chain is v0.2's form only, and every
    /// entry of it is a certificate, as sigstore-js reads bundles.
    #[test]
    fn a_chain_is_v0_2_s_and_names_certificates_only() {
        let chained = |media: &str, certs: Value| {
            let mut b = to_bundle(&att());
            b["mediaType"] = json!(media);
            let vm = b["verificationMaterial"].as_object_mut().unwrap();
            vm.remove("certificate");
            vm.insert(
                "x509CertificateChain".into(),
                json!({ "certificates": certs }),
            );
            b
        };
        let good = json!([{"rawBytes": "Y2VydA=="}, {"rawBytes": "Y2E="}]);
        assert_eq!(
            to_attestation(&chained(BUNDLE_V02, good.clone())).unwrap(),
            att()
        );
        for media in [
            BUNDLE_V03,
            "application/vnd.dev.sigstore.bundle+json;version=0.3",
        ] {
            assert_eq!(
                to_attestation(&chained(media, good.clone()))
                    .unwrap_err()
                    .reason,
                reason::MALFORMED,
                "{media}"
            );
        }
        let many: Vec<Value> = (0..=MAX_CHAIN)
            .map(|_| json!({"rawBytes": "Y2E="}))
            .collect();
        for bad in [
            json!([{"rawBytes": "Y2VydA=="}, 42]),
            json!([{"rawBytes": "Y2VydA=="}, "junk"]),
            json!([{"rawBytes": "Y2VydA=="}, {"evil": true}]),
            json!([{"rawBytes": "Y2VydA=="}, {"rawBytes": ""}]),
            json!([{"rawBytes": "Y2VydA=="}, {"rawBytes": 1}]),
            Value::Array(many),
        ] {
            assert_eq!(
                to_attestation(&chained(BUNDLE_V02, bad.clone()))
                    .unwrap_err()
                    .reason,
                reason::MALFORMED,
                "{bad}"
            );
        }
    }
}
