//! The cache key (spine AD-18): `(source sha256, R minor, distro, arch,
//! image digest, LinkingTo versions)`, each LinkingTo version identified by
//! its source sha256 (story 6.1 review F67: two sources of one version
//! with other bytes compile other headers in). A key is built at most once.

use registry_store::kinds::key_part;
use registry_types::Digest;
use registry_types::id::OrgId;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// A LinkingTo package's version and its source's sha256 hex (`?` when
/// the repository holds none).
pub type LinkingTo = BTreeMap<String, (String, String)>;

/// `build:<source hex>:<r_minor>:<distro>:<arch>:<image digest>:<linking_to>`,
/// each part through [`key_part`]; `linking_to` is `-` when there is none,
/// else the lowercase sha256 hex of the lines `<pkg>@<version>@<source
/// sha256 hex>\n` in name order (hashed, so a long list keeps the key
/// within an index row on every backend).
pub fn cache_key(
    source: Digest,
    r_minor: &str,
    distro: &str,
    arch: &str,
    image_digest: &str,
    linking_to: &LinkingTo,
) -> String {
    let lt = if linking_to.is_empty() {
        "-".to_owned()
    } else {
        let mut h = Sha256::new();
        for (p, (v, d)) in linking_to {
            h.update(format!("{p}@{v}@{d}\n").as_bytes());
        }
        hex::encode(h.finalize())
    };
    let hex = source.to_string();
    let hex = hex.strip_prefix("sha256:").unwrap_or(&hex).to_owned();
    format!(
        "build:{hex}:{}:{}:{}:{}:{}",
        key_part(r_minor),
        key_part(distro),
        key_part(arch),
        key_part(image_digest),
        key_part(&lt)
    )
}

/// The most rebuilds in a row the planner looks through for one that nothing
/// holds.
pub const MAX_REBUILDS: usize = 8;

/// The key of a rebuild of a held binary (E06 story 6.7): `held`'s six parts
/// and a seventh, which names what is avoided: the binary of `held` and the
/// quarantined dependencies `holders` that hold it. So every planner names
/// the same rebuild, a binary held again (by another dependency) gets
/// another key, and nothing leads back to one that was held.
pub fn rebuild_key(held: &str, holders: &[Digest]) -> String {
    let mut sorted: Vec<String> = holders.iter().map(ToString::to_string).collect();
    sorted.sort();
    let mut h = Sha256::new();
    h.update(held.as_bytes());
    for d in &sorted {
        h.update(b"\n");
        h.update(d.as_bytes());
    }
    let marker = &hex::encode(h.finalize())[..32];
    format!("{}:r{marker}", base_of(held))
}

/// The key of a rebuild of a held binary that passes over a built one of
/// another repository (7B-F792): `passed` was built with `missing`, which
/// this repository, of the organisation `org`, does not publish. The shape is
/// [`rebuild_key`]'s; the last line hashed is no digest, so the two never
/// name one rebuild. Every repository of the organisation that lacks the same
/// shares it, and another organisation adds no link to its chain (7B-F796).
pub fn detour_key(passed: &str, missing: &[Digest], org: OrgId) -> String {
    let mut sorted: Vec<String> = missing.iter().map(ToString::to_string).collect();
    sorted.sort();
    let mut h = Sha256::new();
    h.update(passed.as_bytes());
    for d in &sorted {
        h.update(b"\n");
        h.update(d.as_bytes());
    }
    h.update(format!("\nnot-published-in:{org}").as_bytes());
    let marker = &hex::encode(h.finalize())[..32];
    format!("{}:r{marker}", base_of(passed))
}

/// The six parts of a key: itself, unless it is a rebuild's.
pub fn base_of(key: &str) -> &str {
    match key.rsplit_once(':') {
        Some((base, last)) if last.len() == 33 && last.starts_with('r') => base,
        _ => key,
    }
}

/// Whether two keys differ in their image digest (their fifth part after
/// `build`).
pub fn other_image(a: &str, b: &str) -> bool {
    a.split(':').nth(5) != b.split(':').nth(5)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Story 6.7 (K3): a rebuild's key is the same from every planner and
    /// never one that was held before; the six parts stay what they are.
    #[test]
    fn a_rebuild_has_a_seventh_part() {
        let src = Digest::from_bytes([1; 32]);
        let key = |image: &str| {
            cache_key(
                src,
                "4.5",
                "ubuntu-24.04",
                "x86_64",
                image,
                &LinkingTo::new(),
            )
        };
        let base = key("sha256:aa");
        assert_eq!(base_of(&base), base);
        let (a, b) = (Digest::from_bytes([2; 32]), Digest::from_bytes([3; 32]));
        let one = rebuild_key(&base, &[a, b]);
        assert_eq!(one, rebuild_key(&base, &[b, a]), "in any order");
        assert_eq!(base_of(&one), base);
        assert_eq!(one.split(':').count(), 8);
        let two = rebuild_key(&one, &[a]);
        assert_eq!(base_of(&two), base, "held again: still one part");
        let mut all = vec![base.clone(), one.clone(), two, rebuild_key(&base, &[a])];
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 4);
        // A LinkingTo hash is as long as it is, and never a rebuild's part.
        let lt: LinkingTo = [("Rcpp".into(), ("1".into(), "aa".repeat(32)))].into();
        let linked = cache_key(src, "4.5", "ubuntu-24.04", "x86_64", "sha256:aa", &lt);
        assert_eq!(base_of(&linked), linked);
        assert!(other_image(&one, &key("sha256:bb")));
        assert!(!other_image(&one, &linked));
    }

    /// 7B-F792: a detour is one key for one view, and no other's.
    #[test]
    fn a_detour_names_what_is_missing_and_for_whom() {
        let d = |n: u8| Digest::from_bytes([n; 32]);
        let base = cache_key(
            d(1),
            "4.5",
            "ubuntu-24.04",
            "x86_64",
            "sha256:aa",
            &LinkingTo::new(),
        );
        let passed = rebuild_key(&base, &[d(2)]);
        let org = |n: u8| -> OrgId {
            format!("01900000-0000-7000-8000-0000000000{n:02}")
                .parse()
                .unwrap()
        };
        let key = detour_key(&passed, &[d(3), d(4)], org(1));
        assert_eq!(key, detour_key(&passed, &[d(4), d(3)], org(1)));
        assert_eq!(base_of(&key), base);
        assert_eq!(key.split(':').count(), 8);
        for other in [
            detour_key(&passed, &[d(3), d(4)], org(2)),
            detour_key(&passed, &[d(3)], org(1)),
            detour_key(&base, &[d(3), d(4)], org(1)),
            rebuild_key(&passed, &[d(3), d(4)]),
            passed,
        ] {
            assert_ne!(key, other);
        }
        // Stored, as every key's text: see the next test.
        assert_eq!(&key[base.len()..], ":r0a1a8603fabe0009ed0dea1f0d0a0a5c");
    }

    /// F513: a key's text is stored, and a build found by it. Any change
    /// makes every stored key unreachable (every binary built again, every
    /// failure forgotten), so this literal changes only with a decision.
    #[test]
    fn the_keys_text_is_pinned() {
        let src = registry_types::Digest::from_bytes([1; 32]);
        let image = format!("sha256:{}", "cd".repeat(32));
        let lt: LinkingTo = [("Rcpp".into(), ("1.0.12".into(), "aa".repeat(32)))].into();
        let source = "01".repeat(32);
        let hex = "cd".repeat(32);
        assert_eq!(
            cache_key(
                src,
                "4.5",
                "ubuntu-24.04",
                "x86_64",
                &image,
                &LinkingTo::new()
            ),
            format!("build:{source}:4.5:ubuntu-24.04:x86_64:sha256%3A{hex}:-")
        );
        assert_eq!(
            cache_key(src, "4.5", "ubuntu-24.04", "x86_64", &image, &lt),
            format!(
                "build:{source}:4.5:ubuntu-24.04:x86_64:sha256%3A{hex}:\
                 b1af6dd6c6e0695a7f3a00a8fdd1dfcb263424f2aad999ddbde0ceeb46872939"
            )
        );
    }

    #[test]
    fn every_input_changes_the_key() {
        let src = registry_types::Digest::from_bytes([1; 32]);
        let other = registry_types::Digest::from_bytes([2; 32]);
        let none = LinkingTo::new();
        let lt = |v: &str, d: &str| -> LinkingTo { [("Rcpp".into(), (v.into(), d.into()))].into() };
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let rcpp = lt("1.0.12", &a);
        let rcpp2 = lt("1.0.13", &a);
        // The same version from other bytes (story 6.1 review F67).
        let rcpp_other = lt("1.0.12", &b);
        let base = cache_key(src, "4.5", "ubuntu-24.04", "x86_64", "sha256:aa", &none);
        assert!(base.starts_with("build:0101"), "{base}");
        assert!(base.ends_with(":sha256%3Aaa:-"), "{base}");
        let keys = [
            cache_key(other, "4.5", "ubuntu-24.04", "x86_64", "sha256:aa", &none),
            cache_key(src, "4.4", "ubuntu-24.04", "x86_64", "sha256:aa", &none),
            cache_key(src, "4.5", "ubuntu-22.04", "x86_64", "sha256:aa", &none),
            cache_key(src, "4.5", "ubuntu-24.04", "arm64", "sha256:aa", &none),
            cache_key(src, "4.5", "ubuntu-24.04", "x86_64", "sha256:bb", &none),
            cache_key(src, "4.5", "ubuntu-24.04", "x86_64", "sha256:aa", &rcpp),
            cache_key(src, "4.5", "ubuntu-24.04", "x86_64", "sha256:aa", &rcpp2),
            cache_key(
                src,
                "4.5",
                "ubuntu-24.04",
                "x86_64",
                "sha256:aa",
                &rcpp_other,
            ),
        ];
        let k = &keys[5];
        let part = k.rsplit(':').next().unwrap();
        assert!(
            part.len() == 64
                && part
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "{k}"
        );
        for (i, k) in keys.iter().enumerate() {
            assert_ne!(k, &base, "input {i}");
            for (j, l) in keys.iter().enumerate() {
                assert!(i == j || k != l, "{i} {j}");
            }
        }
        assert_eq!(
            base,
            cache_key(src, "4.5", "ubuntu-24.04", "x86_64", "sha256:aa", &none),
            "the same inputs give the same key"
        );
    }
}
