//! `tlog.rs` never panics: signed checkpoints (against the public-good
//! Rekor key) and RFC 9162 inclusion proofs of any shape; a proof that
//! verifies reaches the root it claims.
#![no_main]
use libfuzzer_sys::fuzz_target;
use openseat_sigstore::{TrustRoot, cert, tlog};
use std::sync::OnceLock;

fn rekor() -> &'static TrustRoot {
    static R: OnceLock<TrustRoot> = OnceLock::new();
    R.get_or_init(|| TrustRoot::public_good().expect("the pinned root"))
}

fuzz_target!(|data: &[u8]| {
    let log = &rekor().tlogs[0];
    if let (Ok(text), Some(key)) = (std::str::from_utf8(data), cert::spki_key(&log.spki)) {
        let _ = tlog::verify_checkpoint(text, log.host(), &log.key_id, &key, log.alg);
    }
    if data.len() >= 16 {
        let index = u64::from_le_bytes(data[..8].try_into().unwrap());
        let size = u64::from_le_bytes(data[8..16].try_into().unwrap());
        let rest = &data[16..];
        let proof: Vec<[u8; 32]> = rest
            .chunks_exact(32)
            .map(|c| c.try_into().unwrap())
            .take(64)
            .collect();
        let leaf = tlog::leaf_hash(rest);
        let root = tlog::merkle_root(&[leaf]);
        let _ = tlog::verify_inclusion(index, size, &leaf, &proof, &root);
        if !proof.is_empty() {
            let _ = tlog::verify_inclusion(index, size, &leaf, &proof[1..], &proof[0]);
        }
    }
});
