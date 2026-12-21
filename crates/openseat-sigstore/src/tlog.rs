//! Rekor v1 transparency-log checks: the RFC 9162 inclusion proof, the
//! signed checkpoint (a signed note) it is checked against, and the signed
//! entry timestamp (SET).

use crate::cert::{self, PublicKey};
use sha2::{Digest, Sha256};

pub fn leaf_hash(body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(body);
    h.finalize().into()
}

pub fn node_hash(l: &[u8], r: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

/// RFC 9162 2.1.3.2: does `proof` take the leaf at `index` of a tree of
/// `size` to `root`?
pub fn verify_inclusion(
    index: u64,
    size: u64,
    leaf: &[u8; 32],
    proof: &[[u8; 32]],
    root: &[u8],
) -> bool {
    if index >= size {
        return false;
    }
    let (mut fnode, mut snode) = (index, size - 1);
    let mut r = *leaf;
    for p in proof {
        if snode == 0 {
            return false;
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            if fnode & 1 == 0 {
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    snode == 0 && r.as_slice() == root
}

/// A checkpoint's signed lines: origin, tree size, root hash.
#[derive(Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: Vec<u8>,
}

/// Parses a signed note and verifies the signature whose key hint is the
/// first 4 bytes of `key_id` with `key` (C2SP signed-note).
pub fn verify_checkpoint(envelope: &str, key_id: &[u8], key: &PublicKey<'_>) -> Option<Checkpoint> {
    use base64::Engine;
    let split = envelope.find("\n\n")?;
    let note = &envelope[..=split];
    let sigs = &envelope[split + 2..];
    let mut lines = note.lines();
    let origin = lines.next()?.to_owned();
    let size: u64 = lines.next()?.parse().ok()?;
    let root = base64::engine::general_purpose::STANDARD
        .decode(lines.next()?)
        .ok()?;
    let hint = key_id.get(..4)?;
    let signed = sigs.lines().any(|l| {
        let Some(rest) = l.strip_prefix("\u{2014} ") else {
            return false;
        };
        let Some((_name, b)) = rest.rsplit_once(' ') else {
            return false;
        };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b) else {
            return false;
        };
        raw.len() > 4
            && &raw[..4] == hint
            && cert::verify_signature(key, note.as_bytes(), &raw[4..])
    });
    signed.then_some(Checkpoint { origin, size, root })
}

/// The canonical JSON a Rekor v1 SET signs.
pub fn set_payload(
    body_b64: &str,
    integrated_time: i64,
    log_id_hex: &str,
    log_index: i64,
) -> Vec<u8> {
    // Keys in lexical order, no whitespace (RFC 8785 for these types).
    format!(
        "{{\"body\":{},\"integratedTime\":{integrated_time},\"logID\":{},\"logIndex\":{log_index}}}",
        serde_json::Value::from(body_b64),
        serde_json::Value::from(log_id_hex)
    )
    .into_bytes()
}

/// The RFC 9162 root of `leaves` (for test logs).
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        1 => leaves[0],
        n => {
            let k = n.next_power_of_two() / 2;
            let k = if k == n { n / 2 } else { k };
            node_hash(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
        }
    }
}

/// The RFC 9162 inclusion proof of leaf `i` (for test logs).
pub fn merkle_proof(leaves: &[[u8; 32]], i: usize) -> Vec<[u8; 32]> {
    if leaves.len() == 1 {
        return Vec::new();
    }
    let n = leaves.len();
    let k = n.next_power_of_two() / 2;
    let k = if k == n { n / 2 } else { k };
    if i < k {
        let mut p = merkle_proof(&leaves[..k], i);
        p.push(merkle_root(&leaves[k..]));
        p
    } else {
        let mut p = merkle_proof(&leaves[k..], i - k);
        p.push(merkle_root(&leaves[..k]));
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inclusion_proofs_verify_for_every_leaf_of_odd_trees() {
        for n in 1..=9usize {
            let leaves: Vec<[u8; 32]> = (0..n).map(|i| leaf_hash(&[i as u8])).collect();
            let root = merkle_root(&leaves);
            for i in 0..n {
                let p = merkle_proof(&leaves, i);
                assert!(
                    verify_inclusion(i as u64, n as u64, &leaves[i], &p, &root),
                    "{n} {i}"
                );
                if n > 1 {
                    assert!(!verify_inclusion(
                        ((i + 1) % n) as u64,
                        n as u64,
                        &leaves[i],
                        &p,
                        &root
                    ));
                    let mut bad = p.clone();
                    bad[0][0] ^= 1;
                    assert!(!verify_inclusion(
                        i as u64, n as u64, &leaves[i], &bad, &root
                    ));
                }
            }
        }
    }
}
