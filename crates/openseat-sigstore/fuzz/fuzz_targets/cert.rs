//! `cert.rs` never panics: a certificate it reads, every accessor of it,
//! and SubjectPublicKeyInfo keys with signatures checked over junk.
#![no_main]
use libfuzzer_sys::fuzz_target;
use openseat_sigstore::cert::{self, Cert, SigAlg};

const OIDS: &[&str] = &[
    cert::OID_SAN,
    cert::OID_SCT_LIST,
    cert::OID_FULCIO_ISSUER_V1,
    cert::OID_FULCIO_ISSUER_V2,
    cert::OID_BUILD_SIGNER_URI,
    cert::OID_SOURCE_REPOSITORY_URI,
    cert::OID_SOURCE_REPOSITORY_REF,
    cert::OID_SOURCE_REPOSITORY_IDENTIFIER,
    cert::OID_SOURCE_REPOSITORY_OWNER_IDENTIFIER,
    cert::OID_BUILD_CONFIG_URI,
];

fuzz_target!(|data: &[u8]| {
    if let Some(c) = Cert::parse(data) {
        for o in OIDS {
            let _ = c.extension(o);
            let _ = c.claim(o);
        }
        let _ = c.oidc_issuer();
        let _ = c.san();
        let _ = c.tbs_without_sct();
        if let Some(k) = c.public_key() {
            let _ = cert::verify_signature(&k, data, data);
        }
    }
    if let Some(k) = cert::spki_key(data) {
        for alg in [
            SigAlg::EcdsaP256Sha256,
            SigAlg::EcdsaP384Sha384,
            SigAlg::Ed25519,
            SigAlg::RsaPkcs1Sha256,
        ] {
            let _ = cert::verify_with(alg, &k, data, data);
        }
    }
});
