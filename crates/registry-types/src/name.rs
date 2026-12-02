//! Organisation and repository names (spine AD-14, consistency
//! conventions): `^[a-z0-9][a-z0-9._-]{0,62}$`, minus the reserved
//! top-level segments.

use crate::{Error, RegistryCode};
use serde::Serialize;

/// Top-level URL segments no organisation or repository may take.
pub const RESERVED: &[&str] = &[
    "api",
    "oauth",
    "ui",
    ".well-known",
    "healthz",
    "readyz",
    "-",
];

/// Which kind of object is named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameKind {
    Org,
    Repo,
}

/// Why a name is refused, as `detail.rule`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NameRule {
    Pattern,
    Reserved,
}

/// Whether `name` matches the pattern and is not reserved.
pub fn check(name: &str) -> Result<(), NameRule> {
    if RESERVED.contains(&name) {
        return Err(NameRule::Reserved);
    }
    let bytes = name.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 63
        && matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9')
        && bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    if ok { Ok(()) } else { Err(NameRule::Pattern) }
}

/// [`check`] as an API error: `org.invalid_name` or `repo.invalid_name`.
pub fn validate(kind: NameKind, name: &str) -> Result<(), Error> {
    check(name).map_err(|rule| {
        let (code, what) = match kind {
            NameKind::Org => (RegistryCode::OrgInvalidName, "organisation"),
            NameKind::Repo => (RegistryCode::RepoInvalidName, "repository"),
        };
        let message = match rule {
            NameRule::Pattern => {
                format!("the {what} name must match ^[a-z0-9][a-z0-9._-]{{0,62}}$")
            }
            NameRule::Reserved => format!("the {what} name is a reserved URL segment"),
        };
        Error::new(code, message).with_detail(serde_json::json!({ "name": name, "rule": rule }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_pattern() {
        for ok in ["default", "a", "0", "py.pi-local_2", &"a".repeat(63)] {
            assert_eq!(check(ok), Ok(()), "{ok}");
        }
    }

    #[test]
    fn refuses_pattern_breaks_and_reserved_segments() {
        for bad in [
            "",
            "Default",
            "-a",
            ".a",
            "_a",
            "a/b",
            "a@b",
            "ä",
            &"a".repeat(64),
        ] {
            assert_eq!(check(bad), Err(NameRule::Pattern), "{bad}");
        }
        for reserved in RESERVED {
            assert_eq!(check(reserved), Err(NameRule::Reserved), "{reserved}");
        }
    }

    #[test]
    fn the_error_names_the_rule() {
        let e = validate(NameKind::Repo, "api").unwrap_err();
        assert_eq!(e.code, RegistryCode::RepoInvalidName);
        assert_eq!(e.detail.unwrap()["rule"], "reserved");
        let e = validate(NameKind::Org, "Bad").unwrap_err();
        assert_eq!(e.code, RegistryCode::OrgInvalidName);
    }
}
