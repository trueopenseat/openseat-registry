//! The cache key (spine AD-18): `(source sha256, R minor, distro, arch,
//! image digest, LinkingTo versions)`. A key is built at most once.

use registry_store::kinds::key_part;
use registry_types::Digest;
use std::collections::BTreeMap;

/// `build:<source hex>:<r_minor>:<distro>:<arch>:<image digest>:<linking_to>`,
/// each part through [`key_part`]; `linking_to` is `<pkg>@<version>` joined
/// by `,` in name order, or `-` when there is none.
pub fn cache_key(
    source: Digest,
    r_minor: &str,
    distro: &str,
    arch: &str,
    image_digest: &str,
    linking_to: &BTreeMap<String, String>,
) -> String {
    let lt = if linking_to.is_empty() {
        "-".to_owned()
    } else {
        linking_to
            .iter()
            .map(|(p, v)| format!("{}@{}", key_part(p), key_part(v)))
            .collect::<Vec<_>>()
            .join(",")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_input_changes_the_key() {
        let src = registry_types::Digest::from_bytes([1; 32]);
        let other = registry_types::Digest::from_bytes([2; 32]);
        let none = BTreeMap::new();
        let rcpp: BTreeMap<String, String> = [("Rcpp".into(), "1.0.12".into())].into();
        let rcpp2: BTreeMap<String, String> = [("Rcpp".into(), "1.0.13".into())].into();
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
        ];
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
