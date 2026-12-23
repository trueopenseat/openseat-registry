//! Julia package names, UUIDs and versions as the registry keeps them.

use std::cmp::Ordering;

/// The longest package name taken (General has none near it).
pub const MAX_NAME: usize = 100;

/// Whether `name` is a Julia package name: an identifier of ASCII
/// letters, digits and `_`, not starting with a digit (Pkg's
/// `Base.isidentifier` for registered names), at most [`MAX_NAME`] long.
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_NAME
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// A UUID in its canonical lowercase hyphenated form, or `None` when
/// `text` is not one (any case taken). The nil UUID is not a package's.
pub fn uuid(text: &str) -> Option<String> {
    let t = text.trim();
    let groups: Vec<&str> = t.split('-').collect();
    let lens = [8, 4, 4, 4, 12];
    if groups.len() != 5
        || groups
            .iter()
            .zip(lens)
            .any(|(g, n)| g.len() != n || !g.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    let out = t.to_ascii_lowercase();
    (out != "00000000-0000-0000-0000-000000000000").then_some(out)
}

/// A version as the registry keeps it: `major.minor.patch`, its own
/// canonical text (no leading zeros). No build metadata (Pkg orders
/// `1.0.0+a` and `1.0.0+b` as one version) and no pre-release (code
/// review 9.1 F126): a registry names each version as a key of
/// `Deps.toml` and `Compat.toml`, which Pkg 1.13.5 reads as a
/// `VersionRange`, and `1.0.0-rc.1` is no range (`invalid base 10 digit
/// 'r'`), so one such key makes the whole package unloadable.
pub fn version(v: &str) -> Option<semver::Version> {
    if v.len() > 128 || v.contains('+') || v.contains('-') {
        return None;
    }
    semver::Version::parse(v)
        .ok()
        .filter(|p| p.to_string() == v)
}

/// Version order, oldest first; a version that does not parse sorts
/// below every one that does, then by text.
pub fn compare(a: &str, b: &str) -> Ordering {
    match (version(a), version(b)) {
        (Some(x), Some(y)) => x.cmp_precedence(&y).then_with(|| a.cmp(b)),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

/// The registry directory of a package: its first letter, upper case,
/// then its name (`A/AcmeUtils`), as General lays them out.
pub fn registry_path(name: &str) -> String {
    let first = name.chars().next().map_or('_', |c| c.to_ascii_uppercase());
    format!("{first}/{name}")
}

/// A UUID version 5 (RFC 9562) of `name` in `namespace` (a canonical
/// UUID).
pub fn uuid_v5(namespace: &str, name: &str) -> String {
    use sha1::Digest as _;
    let ns = hex::decode(namespace.replace('-', "")).unwrap_or_default();
    let mut h = sha1::Sha1::new();
    h.update(&ns);
    h.update(name.as_bytes());
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &x[0..8],
        &x[8..12],
        &x[12..16],
        &x[16..20],
        &x[20..32]
    )
}

/// `pkg:julia/<name>@<version>?uuid=<uuid>` (the purl spec's `julia`
/// type qualifies a name by its UUID).
pub fn purl(name: &str, version: &str, uuid: &str) -> String {
    format!("pkg:julia/{name}@{version}?uuid={uuid}")
}

/// The UUID a Julia purl qualifies its name with (`?uuid=`), canonical.
pub fn purl_uuid(purl: &str) -> Option<String> {
    let (_, q) = purl.split_once('?')?;
    q.split('&')
        .find_map(|kv| kv.strip_prefix("uuid="))
        .and_then(uuid)
}

/// The name prefix of an artifact as a proxy keeps it (story 9.2): an
/// artifact is the one file of the pseudo-package `artifact-<tree hash>`,
/// version `<tree hash>`. The hyphen is in no Julia package name, so no
/// package is ever mistaken for one.
pub const ARTIFACT_PREFIX: &str = "artifact-";

/// Whether `h` is a git tree hash as Pkg writes one: 40 lowercase hex.
pub fn tree_hash(h: &str) -> bool {
    h.len() == 40
        && h.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The tree hash of an artifact pseudo-package name, if it is one.
pub fn artifact_hash(package: &str) -> Option<&str> {
    package
        .strip_prefix(ARTIFACT_PREFIX)
        .filter(|h| tree_hash(h))
}

/// Whether `name` starts an artifact pseudo-package name: the prefix,
/// then at most a tree hash's lowercase hex digits. An allowlist names
/// artifacts with it (`artifact-*`; code review 9.2 F349).
pub fn artifact_name_prefix(name: &str) -> bool {
    name.strip_prefix(ARTIFACT_PREFIX).is_some_and(|h| {
        h.len() <= 40
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

/// The pseudo-package of the artifact `hash`.
pub fn artifact_package(hash: &str) -> String {
    format!("{ARTIFACT_PREFIX}{hash}")
}

/// An upstream registry's version (story 9.2: General keeps JLL builds
/// as `1.2.3+0`, and a few pre-releases): `major.minor.patch` and
/// whatever pre-release or build follows, as Pkg parses a
/// `VersionNumber`. `None` when it is not one.
pub fn upstream_version(v: &str) -> Option<semver::Version> {
    if v.len() > 128 {
        return None;
    }
    semver::Version::parse(v).ok()
}

/// The `major.minor.patch` of a version: the key a registry's
/// `Deps.toml` and `Compat.toml` name it by, a range Pkg reads (its
/// `VersionBound` ignores pre-release and build, so every build of
/// `1.2.3` is in `["1.2.3"]`).
pub fn base_version(v: &str) -> String {
    v.split(['-', '+']).next().unwrap_or(v).to_owned()
}

/// Upstream version order, oldest first: by precedence, builds by their
/// text (`1.2.3+0` < `1.2.3+1`); one that does not parse sorts below
/// every one that does.
pub fn compare_upstream(a: &str, b: &str) -> Ordering {
    match (upstream_version(a), upstream_version(b)) {
        (Some(x), Some(y)) => x.cmp(&y).then_with(|| a.cmp(b)),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_names_and_upstream_versions() {
        let h = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(artifact_hash(&artifact_package(h)), Some(h));
        assert!(!valid_name(&artifact_package(h)));
        for bad in [
            "artifact-0123",
            "artifact-0123456789ABCDEF0123456789ABCDEF01234567",
            "Artifact",
        ] {
            assert_eq!(artifact_hash(bad), None, "{bad}");
        }
        assert_eq!(base_version("1.2.3+0"), "1.2.3");
        assert_eq!(base_version("1.2.3-DEV"), "1.2.3");
        assert_eq!(base_version("1.2.3"), "1.2.3");
        assert!(upstream_version("3.0.13+1").is_some());
        assert_eq!(compare_upstream("1.2.3+0", "1.2.3+1"), Ordering::Less);
        assert_eq!(compare_upstream("1.2.3+1", "1.2.4"), Ordering::Less);
        assert_eq!(compare_upstream("x", "0.0.1"), Ordering::Less);
    }

    #[test]
    fn names_are_identifiers() {
        for ok in ["AcmeUtils", "_Private", "A", "Foo2", "foo_bar"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in [
            "",
            "2Foo",
            "Foo.jl",
            "foo-bar",
            "Foo Bar",
            "Fö",
            &"a".repeat(101),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn uuids_are_canonical() {
        assert_eq!(
            uuid("7876AF07-990D-54B4-AB0E-23690620F79A").as_deref(),
            Some("7876af07-990d-54b4-ab0e-23690620f79a")
        );
        for bad in [
            "",
            "7876af07990d54b4ab0e23690620f79a",
            "7876af07-990d-54b4-ab0e-23690620f79",
            "7876af07-990d-54b4-ab0e-23690620f79g",
            "00000000-0000-0000-0000-000000000000",
        ] {
            assert_eq!(uuid(bad), None, "{bad}");
        }
    }

    #[test]
    fn versions_are_clean_semver_without_build_metadata() {
        for ok in ["0.3.0", "1.0.0", "10.20.30"] {
            assert!(version(ok).is_some(), "{ok}");
        }
        for bad in [
            "0.3",
            "v0.3.0",
            "01.0.0",
            "1.0.0+b",
            "1.0.0-rc.1",
            "1.0.0-DEV",
            "1.0.0 ",
            "",
        ] {
            assert!(version(bad).is_none(), "{bad}");
        }
        assert_eq!(compare("1.0.0", "1.0.1"), Ordering::Less);
        assert_eq!(compare("0.10.0", "0.9.0"), Ordering::Greater);
    }

    #[test]
    fn registry_paths_and_v5_uuids() {
        assert_eq!(registry_path("acmeUtils"), "A/acmeUtils");
        assert_eq!(registry_path("_x"), "_/_x");
        // RFC 9562 Appendix A.4: v5 of "www.example.com" in the DNS namespace.
        assert_eq!(
            uuid_v5("6ba7b810-9dad-11d1-80b4-00c04fd430c8", "www.example.com"),
            "2ed6657d-e927-568b-95e1-2665a8aea6a2"
        );
    }
}
