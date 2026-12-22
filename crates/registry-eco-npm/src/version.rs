//! npm versions: Semantic Versioning 2.0, as the registry keeps them
//! (`1.0.0`, `2.0.0-beta.1`, `1.0.0+build.5`). The registry never takes
//! loose forms (`v1.0`, `=1.0.0`): npm publish cleans them before it
//! sends, and an upstream packument lists clean ones.

use std::cmp::Ordering;

/// The version when it is a clean SemVer 2.0 version (its own canonical
/// text), else `None`.
pub fn parse(v: &str) -> Option<semver::Version> {
    if v.len() > 256 {
        return None;
    }
    semver::Version::parse(v)
        .ok()
        .filter(|p| p.to_string() == v)
}

/// Whether `v` is a pre-release (`1.0.0-rc.1`).
pub fn is_prerelease(v: &str) -> bool {
    parse(v).is_some_and(|p| !p.pre.is_empty())
}

/// SemVer precedence, oldest first; build metadata, which precedence
/// ignores, then orders by text, so the order is total. A version that is
/// not SemVer sorts below every one that is.
pub fn compare(a: &str, b: &str) -> Ordering {
    match (parse(a), parse(b)) {
        (Some(x), Some(y)) => x.cmp_precedence(&y).then_with(|| a.cmp(b)),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_semver_and_ordered_by_precedence() {
        assert!(parse("1.0.0").is_some());
        assert!(parse("1.0.0-beta.1+b5").is_some());
        for bad in ["v1.0.0", "1.0", "=1.0.0", "01.0.0", "1.0.0 ", ""] {
            assert!(parse(bad).is_none(), "{bad}");
        }
        let mut v = vec![
            "1.10.0",
            "1.2.0",
            "1.0.0",
            "1.0.0-rc.1",
            "1.0.0-alpha",
            "2.0.0-0",
            "1.0.0-alpha.10",
            "1.0.0-alpha.2",
        ];
        v.sort_by(|a, b| compare(a, b));
        assert_eq!(
            v,
            [
                "1.0.0-alpha",
                "1.0.0-alpha.2",
                "1.0.0-alpha.10",
                "1.0.0-rc.1",
                "1.0.0",
                "1.2.0",
                "1.10.0",
                "2.0.0-0"
            ]
        );
        assert!(is_prerelease("2.0.0-0") && !is_prerelease("2.0.0"));
    }
}
