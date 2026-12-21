//! Rekor v1 transparency-log checks: the RFC 9162 inclusion proof, the
//! signed checkpoint (a signed note) it is checked against, and the signed
//! entry timestamp (SET).

use crate::cert::{self, PublicKey, SigAlg};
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

/// Parses a signed note and verifies the signature of `name` whose key
/// hint is the first 4 bytes of `key_id` with `key` under `alg` (C2SP
/// signed-note). Lines end in `\n` only: a `\r` would make the parsed
/// text differ from the signed bytes (review F37). The first line (the
/// origin) must start `<name> - ` (Rekor v1: `<host> - <tree id>`;
/// review F24), and any lines after the root hash are extension lines,
/// signed but not read.
pub fn verify_checkpoint(
    envelope: &str,
    name: &str,
    key_id: &[u8],
    key: &PublicKey<'_>,
    alg: SigAlg,
) -> Option<Checkpoint> {
    use base64::Engine;
    if envelope.contains('\r') {
        return None;
    }
    let split = envelope.find("\n\n")?;
    let note = &envelope[..=split];
    let sigs = &envelope[split + 2..];
    let mut lines = note.split_terminator('\n');
    let origin = lines.next()?.to_owned();
    let rest = origin.strip_prefix(name)?.strip_prefix(" - ")?;
    if rest.is_empty() {
        return None;
    }
    let size = crate::der::decimal(lines.next()?)?;
    let root = base64::engine::general_purpose::STANDARD
        .decode(lines.next()?)
        .ok()?;
    let hint = key_id.get(..4)?;
    // Every line after the note is a well-formed signature line, ended by
    // `\n`: nothing unsigned rides along (fuzzing found trailing bytes
    // accepted and served; ADR-006).
    if !sigs.ends_with('\n')
        || !sigs.split_terminator('\n').all(|l| {
            l.strip_prefix("\u{2014} ")
                .and_then(|r| r.rsplit_once(' '))
                .is_some_and(|(n, b)| {
                    !n.is_empty()
                        && !n.contains(char::is_whitespace)
                        && base64::engine::general_purpose::STANDARD
                            .decode(b)
                            .is_ok_and(|raw| raw.len() > 4)
                })
        })
    {
        return None;
    }
    let signed = sigs.split_terminator('\n').any(|l| {
        let Some(rest) = l.strip_prefix("\u{2014} ") else {
            return false;
        };
        let Some((signer, b)) = rest.rsplit_once(' ') else {
            return false;
        };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b) else {
            return false;
        };
        signer == name
            && raw.len() > 4
            && &raw[..4] == hint
            && cert::verify_with(alg, key, note.as_bytes(), &raw[4..])
    });
    signed.then_some(Checkpoint { origin, size, root })
}

/// The canonical JSON a Rekor v1 SET signs.
pub fn set_payload(
    body_b64: &str,
    integrated_time: u64,
    log_id_hex: &str,
    log_index: u64,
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
