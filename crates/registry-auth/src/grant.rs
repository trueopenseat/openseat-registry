//! Grants: `(action, resource)` (tokens-federation.yaml `x-grammar`;
//! AD-48).

use crate::invalid_grant;
use registry_types::Error;
use registry_types::name;
use serde_json::{Value, json};
use std::fmt;

/// What a grant allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    Read,
    Stage,
    Publish,
    DistTag,
    Approve,
    Yank,
    Admin,
    JobsLease,
}

impl Action {
    pub const ALL: &'static [Action] = &[
        Action::Read,
        Action::Stage,
        Action::Publish,
        Action::DistTag,
        Action::Approve,
        Action::Yank,
        Action::Admin,
        Action::JobsLease,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Action::Read => "read",
            Action::Stage => "stage",
            Action::Publish => "publish",
            Action::DistTag => "dist_tag",
            Action::Approve => "approve",
            Action::Yank => "yank",
            Action::Admin => "admin",
            Action::JobsLease => "jobs:lease",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.as_str() == text)
    }

    /// Whether a grant of `self` allows `wanted`: the same action, or
    /// `admin`, which implies every other action but `jobs:lease`.
    pub fn implies(self, wanted: Action) -> bool {
        self == wanted || (self == Action::Admin && wanted != Action::JobsLease)
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a grant is on: `*` ⊇ `<org>/*` ⊇ `<org>/<repo>` ⊇
/// `<org>/<repo>/<glob>`, and `pool/<name>` apart.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Resource {
    /// `*`: the installation.
    Installation,
    /// `<org>/*`.
    Org(String),
    /// `<org>/<repo>`.
    Repo(String, String),
    /// `<org>/<repo>/<glob>`: packages whose normalised name matches.
    Package(String, String, String),
    /// `pool/<name>`: a worker pool.
    Pool(String),
}

impl Resource {
    /// Parses the resource grammar; `None` when `text` is not a resource.
    pub fn parse(text: &str) -> Option<Self> {
        if text == "*" {
            return Some(Resource::Installation);
        }
        if let Some(pool) = text.strip_prefix("pool/") {
            return name::check(pool)
                .is_ok()
                .then(|| Resource::Pool(pool.to_owned()));
        }
        let parts: Vec<&str> = text.split('/').collect();
        let ok = |n: &str| name::check(n).is_ok();
        match parts.as_slice() {
            [org, "*"] if ok(org) => Some(Resource::Org((*org).to_owned())),
            [org, repo] if ok(org) && ok(repo) => {
                Some(Resource::Repo((*org).to_owned(), (*repo).to_owned()))
            }
            [org, repo, glob] if ok(org) && ok(repo) && valid_glob(glob) => Some(
                Resource::Package((*org).to_owned(), (*repo).to_owned(), (*glob).to_owned()),
            ),
            _ => None,
        }
    }

    /// Whether everything `other` names lies inside `self` (a package
    /// glob only covers the same glob, or is covered by `*`).
    pub fn includes(&self, other: &Resource) -> bool {
        use Resource::*;
        match (self, other) {
            (Pool(a), Pool(b)) => a == b,
            (Pool(_), _) | (_, Pool(_)) => false,
            (Installation, _) => true,
            (Org(o), Org(p)) => o == p,
            (Org(o), Repo(p, _) | Package(p, _, _)) => o == p,
            (Repo(o, r), Repo(p, s) | Package(p, s, _)) => o == p && r == s,
            (Package(o, r, g), Package(p, s, h)) => o == p && r == s && (g == h || g == "*"),
            _ => false,
        }
    }
}

impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Resource::Installation => f.write_str("*"),
            Resource::Org(o) => write!(f, "{o}/*"),
            Resource::Repo(o, r) => write!(f, "{o}/{r}"),
            Resource::Package(o, r, g) => write!(f, "{o}/{r}/{g}"),
            Resource::Pool(p) => write!(f, "pool/{p}"),
        }
    }
}

/// A package glob: 1–200 characters, no `/`, no whitespace or control
/// characters; `*` any run, `?` one character.
fn valid_glob(glob: &str) -> bool {
    !glob.is_empty()
        && glob.len() <= 200
        && glob
            .chars()
            .all(|c| c != '/' && !c.is_whitespace() && !c.is_control())
}

/// Whether `name` matches `glob` (`*` any run, `?` one character).
pub fn glob_match(glob: &str, name: &str) -> bool {
    let g: Vec<char> = glob.chars().collect();
    let n: Vec<char> = name.chars().collect();
    let (mut gi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if gi < g.len() && (g[gi] == '?' || g[gi] == n[ni]) {
            gi += 1;
            ni += 1;
        } else if gi < g.len() && g[gi] == '*' {
            star = Some((gi, ni));
            gi += 1;
        } else if let Some((sg, sn)) = star {
            gi = sg + 1;
            ni = sn + 1;
            star = Some((sg, sn + 1));
        } else {
            return false;
        }
    }
    g[gi..].iter().all(|c| *c == '*')
}

/// One grant.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Grant {
    pub action: Action,
    pub resource: Resource,
}

impl Grant {
    pub fn new(action: Action, resource: Resource) -> Self {
        Self { action, resource }
    }

    /// Parses and checks one grant (AD-48): a known action and resource,
    /// `read` only on `*`, `<org>/*` or `<org>/<repo>` (a package-level
    /// read would leak index names), `jobs:lease` only on a pool and
    /// nothing else on one. `field` names the grant in the error.
    pub fn parse(action: &str, resource: &str, field: &str) -> Result<Grant, Error> {
        let a = Action::parse(action)
            .ok_or_else(|| invalid_grant(&format!("{field}.action"), "not an action"))?;
        let r = Resource::parse(resource).ok_or_else(|| {
            invalid_grant(
                &format!("{field}.resource"),
                "not a resource: *, <org>/*, <org>/<repo>, <org>/<repo>/<glob> or pool/<name>",
            )
        })?;
        match (&a, &r) {
            (Action::JobsLease, Resource::Pool(_)) => {}
            (Action::JobsLease, _) => {
                return Err(invalid_grant(
                    &format!("{field}.resource"),
                    "jobs:lease is granted on pool/<name> only",
                ));
            }
            (_, Resource::Pool(_)) => {
                return Err(invalid_grant(
                    &format!("{field}.action"),
                    "a pool takes jobs:lease only",
                ));
            }
            (Action::Read, Resource::Package(..)) => {
                return Err(invalid_grant(
                    &format!("{field}.resource"),
                    "read is granted on *, <org>/* or <org>/<repo>, not on packages",
                ));
            }
            _ => {}
        }
        Ok(Grant::new(a, r))
    }

    /// Parses a JSON list of `{action, resource}` (a request body or a
    /// stored token's grants).
    pub fn parse_list(v: &Value, field: &str) -> Result<Vec<Grant>, Error> {
        let items = v
            .as_array()
            .ok_or_else(|| invalid_grant(field, "a list of {action, resource}"))?;
        items
            .iter()
            .enumerate()
            .map(|(i, g)| {
                let f = format!("{field}[{i}]");
                let obj = g
                    .as_object()
                    .filter(|o| o.len() == 2)
                    .ok_or_else(|| invalid_grant(&f, "an object {action, resource}"))?;
                match (
                    obj.get("action").and_then(Value::as_str),
                    obj.get("resource").and_then(Value::as_str),
                ) {
                    (Some(a), Some(r)) => Grant::parse(a, r, &f),
                    _ => Err(invalid_grant(&f, "an object {action, resource}")),
                }
            })
            .collect()
    }

    /// Whether this grant includes all of `other` (issuing a grant).
    pub fn includes(&self, other: &Grant) -> bool {
        self.action.implies(other.action) && self.resource.includes(&other.resource)
    }

    pub fn to_json(&self) -> Value {
        json!({ "action": self.action.as_str(), "resource": self.resource.to_string() })
    }
}

/// Grants as their JSON list.
pub fn to_json(grants: &[Grant]) -> Value {
    Value::Array(grants.iter().map(Grant::to_json).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::RegistryCode;

    #[test]
    fn resources_parse_and_print() {
        for text in [
            "*",
            "acme/*",
            "acme/internal",
            "acme/internal/acme*",
            "acme/internal/a?c",
            "pool/scanners",
        ] {
            assert_eq!(Resource::parse(text).unwrap().to_string(), text);
        }
        for bad in [
            "",
            "acme",
            "Acme/*",
            "acme/",
            "acme/internal/",
            "acme/internal/a/b",
            "acme/internal/a b",
            "pool/",
            "pool/Big",
            "*/x",
            "api/*",
        ] {
            assert_eq!(Resource::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_grammar_refuses_reads_on_packages_and_leases_off_pools() {
        assert!(Grant::parse("read", "acme/internal", "g").is_ok());
        assert!(Grant::parse("stage", "acme/internal/acme*", "g").is_ok());
        assert!(Grant::parse("jobs:lease", "pool/scanners", "g").is_ok());
        for (a, r) in [
            ("read", "acme/internal/acme*"),
            ("jobs:lease", "acme/internal"),
            ("jobs:lease", "*"),
            ("admin", "pool/scanners"),
            ("read", "pool/scanners"),
            ("write", "acme/internal"),
            ("read", "acme"),
        ] {
            let e = Grant::parse(a, r, "grants[0]").unwrap_err();
            assert_eq!(e.code, RegistryCode::AuthInvalidGrant, "{a} {r}");
            assert!(
                e.detail.unwrap()["field"]
                    .as_str()
                    .unwrap()
                    .starts_with("grants[0]")
            );
        }
        let list = json!([{ "action": "read", "resource": "acme/*" }, { "action": "x" }]);
        assert_eq!(
            Grant::parse_list(&list, "grants").unwrap_err().code,
            RegistryCode::AuthInvalidGrant
        );
    }

    #[test]
    fn globs() {
        assert!(glob_match("acme*", "acmeutils"));
        assert!(glob_match("acme*", "acme"));
        assert!(!glob_match("acme*", "othertool"));
        assert!(glob_match("*utils", "acmeutils"));
        assert!(glob_match("a?me*", "acmex"));
        assert!(!glob_match("a?me", "ame"));
        assert!(glob_match("*", ""));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXbYY"));
    }

    #[test]
    fn coverage_follows_the_resource_ladder() {
        let g = |a, r| Grant::parse(a, r, "g").unwrap();
        assert!(g("admin", "*").includes(&g("read", "acme/internal")));
        assert!(g("admin", "*").includes(&g("stage", "beta/x/y*")));
        assert!(!g("admin", "*").includes(&g("jobs:lease", "pool/scanners")));
        assert!(g("read", "acme/*").includes(&g("read", "acme/internal")));
        assert!(!g("read", "acme/*").includes(&g("read", "beta/internal")));
        assert!(!g("read", "acme/internal").includes(&g("read", "acme/*")));
        assert!(g("publish", "acme/internal").includes(&g("publish", "acme/internal/acme*")));
        assert!(g("publish", "acme/internal/*").includes(&g("publish", "acme/internal/acme*")));
        assert!(!g("publish", "acme/internal/acme*").includes(&g("publish", "acme/internal/*")));
        assert!(!g("stage", "acme/internal").includes(&g("publish", "acme/internal")));
        assert!(g("jobs:lease", "pool/a").includes(&g("jobs:lease", "pool/a")));
        assert!(!g("jobs:lease", "pool/a").includes(&g("jobs:lease", "pool/b")));
    }
}
