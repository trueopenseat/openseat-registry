//! The caller of one request and what it may do (AD-46, AD-50, AD-56).

use crate::grant::{Action, Grant, Resource, glob_match};
use crate::unauthorized;
use registry_types::{Error, Millis, Principal, RegistryCode};
use serde_json::json;

/// What a request acts on. Package names are the type-normalised ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target<'a> {
    Installation,
    Org(&'a str),
    Repo {
        org: &'a str,
        repo: &'a str,
        public: bool,
    },
    Package {
        org: &'a str,
        repo: &'a str,
        public: bool,
        package: &'a str,
    },
    Pool(&'a str),
}

impl Target<'_> {
    /// The resource string an `auth.forbidden` detail names.
    pub fn resource(&self) -> String {
        match self {
            Target::Installation => "*".to_owned(),
            Target::Org(o) => format!("{o}/*"),
            Target::Repo { org, repo, .. } => format!("{org}/{repo}"),
            Target::Package {
                org, repo, package, ..
            } => format!("{org}/{repo}/{package}"),
            Target::Pool(p) => format!("pool/{p}"),
        }
    }

    /// The repository a repository or package target lies in, with its
    /// visibility.
    fn repository(&self) -> Option<(&str, &str, bool)> {
        match *self {
            Target::Repo { org, repo, public }
            | Target::Package {
                org, repo, public, ..
            } => Some((org, repo, public)),
            _ => None,
        }
    }
}

/// Whether `r` covers the request target `t` (a package glob is matched
/// against the request's package name).
fn resource_covers(r: &Resource, t: &Target) -> bool {
    match (r, t) {
        (Resource::Pool(a), Target::Pool(b)) => a == b,
        (Resource::Pool(_), _) | (_, Target::Pool(_)) => false,
        (Resource::Installation, _) => true,
        (Resource::Org(o), Target::Org(p)) => o == p,
        (Resource::Org(o), Target::Repo { org, .. } | Target::Package { org, .. }) => o == org,
        (
            Resource::Repo(o, r),
            Target::Repo { org, repo, .. } | Target::Package { org, repo, .. },
        ) => o == org && r == repo,
        (
            Resource::Package(o, r, g),
            Target::Package {
                org, repo, package, ..
            },
        ) => o == org && r == repo && glob_match(g, package),
        _ => false,
    }
}

fn set_covers(set: &[Grant], a: Action, t: &Target) -> bool {
    set.iter()
        .any(|g| g.action.implies(a) && resource_covers(&g.resource, t))
}

/// Effective rights (AD-50).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rights {
    /// Anonymous: public reads only.
    None,
    /// The bootstrap admin: `admin` on `*`, and every pool.
    All,
    /// The intersection of these grant sets: a request is allowed when
    /// every set covers it (the token's grants, then the owner's current
    /// rights). Never materialised.
    Sets(Vec<Vec<Grant>>),
}

/// What kind of credential the caller presented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerKind {
    Anonymous,
    BootstrapAdmin,
    /// A user's personal token.
    User,
    /// A worker token: leases jobs, never reads repositories.
    Worker,
}

/// The caller of one request.
#[derive(Clone, Debug)]
pub struct Caller {
    pub principal: Principal,
    pub kind: CallerKind,
    rights: Rights,
    /// The token's own grants (for listings and `/users/me`).
    grants: Vec<Grant>,
    /// When the credential itself expires (`None`: never, or not a token).
    expires_at: Option<Millis>,
    /// The console session the caller presented (AD-51), if any.
    session_id: Option<String>,
}

impl Caller {
    pub fn anonymous() -> Self {
        Self {
            principal: Principal::anonymous(),
            kind: CallerKind::Anonymous,
            rights: Rights::None,
            grants: Vec::new(),
            expires_at: None,
            session_id: None,
        }
    }

    pub fn bootstrap_admin() -> Self {
        Self {
            principal: Principal::bootstrap_admin(),
            kind: CallerKind::BootstrapAdmin,
            rights: Rights::All,
            grants: vec![Grant::new(Action::Admin, Resource::Installation)],
            expires_at: None,
            session_id: None,
        }
    }

    /// A user's token: `grants` ∩ `owner` (the user's role expansions).
    pub fn user(principal: Principal, grants: Vec<Grant>, owner: Vec<Grant>) -> Self {
        Self {
            principal,
            kind: CallerKind::User,
            rights: Rights::Sets(vec![grants.clone(), owner]),
            grants,
            expires_at: None,
            session_id: None,
        }
    }

    /// A user's console session (AD-51): no grants of its own, the user's
    /// current rights (tokens-federation.yaml `x-session.rights`).
    pub fn session(principal: Principal, owner: Vec<Grant>, session_id: String) -> Self {
        Self {
            principal,
            kind: CallerKind::User,
            rights: Rights::Sets(vec![owner.clone()]),
            grants: owner,
            expires_at: None,
            session_id: Some(session_id),
        }
    }

    /// A worker token: its own grants are its rights.
    pub fn worker(principal: Principal, grants: Vec<Grant>) -> Self {
        Self {
            principal,
            kind: CallerKind::Worker,
            rights: Rights::Sets(vec![grants.clone()]),
            grants,
            expires_at: None,
            session_id: None,
        }
    }

    /// The same caller, whose credential expires at `at`.
    #[must_use]
    pub fn expiring(mut self, at: Option<Millis>) -> Self {
        self.expires_at = at;
        self
    }

    /// When the caller's credential expires (`None`: it does not).
    pub fn expires_at(&self) -> Option<Millis> {
        self.expires_at
    }

    /// The console session id when the caller signed in with one.
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    pub fn is_anonymous(&self) -> bool {
        self.kind == CallerKind::Anonymous
    }

    pub fn rights(&self) -> &Rights {
        &self.rights
    }

    /// The token's own grants (`[admin *]` for the bootstrap admin).
    pub fn token_grants(&self) -> &[Grant] {
        &self.grants
    }

    /// The effective rights as grants (`/users/me`, AD-50): the token's
    /// grants intersected with every other rights set, grant by grant
    /// (the narrower action on the narrower resource where both nest),
    /// without the ones another result already includes.
    pub fn effective_grants(&self) -> Vec<Grant> {
        let sets = match &self.rights {
            Rights::None => return Vec::new(),
            Rights::All => return vec![Grant::new(Action::Admin, Resource::Installation)],
            Rights::Sets(sets) => sets,
        };
        let Some((first, rest)) = sets.split_first() else {
            return Vec::new();
        };
        let mut out = first.clone();
        for set in rest {
            let mut next = Vec::new();
            for a in &out {
                for b in set {
                    if let Some(m) = meet(a, b)
                        && !next.contains(&m)
                    {
                        next.push(m);
                    }
                }
            }
            out = next;
        }
        let keep: Vec<bool> = out
            .iter()
            .enumerate()
            .map(|(i, g)| {
                !out.iter()
                    .enumerate()
                    .any(|(j, h)| j != i && h != g && h.includes(g))
            })
            .collect();
        out.into_iter()
            .zip(keep)
            .filter_map(|(g, k)| k.then_some(g))
            .collect()
    }

    /// Whether the caller may do `a` on `t` (pure: rights are loaded).
    pub fn can(&self, a: Action, t: &Target) -> bool {
        match &self.rights {
            Rights::None => false,
            Rights::All => true,
            Rights::Sets(sets) => !sets.is_empty() && sets.iter().all(|s| set_covers(s, a, t)),
        }
    }

    /// The read gate (INV-7): a private repository (or package in one)
    /// needs `read`; a worker token never passes (it is not a client
    /// credential). Fails with the one identical `401`.
    pub fn read_gate(&self, t: &Target) -> Result<(), Error> {
        let Some((org, repo, public)) = t.repository() else {
            return Ok(());
        };
        if self.kind == CallerKind::Worker {
            return Err(unauthorized());
        }
        let repo_target = Target::Repo { org, repo, public };
        if public || self.can(Action::Read, &repo_target) {
            Ok(())
        } else {
            Err(unauthorized())
        }
    }

    /// The read gate, then `a` on `t`: an anonymous caller gets `401`
    /// (so clients send their credential), anyone else lacking `a` gets
    /// `403 auth.forbidden {action, resource}`.
    pub fn require(&self, a: Action, t: &Target) -> Result<(), Error> {
        if self.is_anonymous() {
            return Err(unauthorized());
        }
        self.read_gate(t)?;
        if self.can(a, t) {
            Ok(())
        } else {
            Err(forbidden(a, t))
        }
    }

    /// Whether every grant in `grants` is inside the caller's effective
    /// rights (issuing a token or binding a role); else `403
    /// auth.grant_exceeds_rights` naming the first one that is not.
    pub fn covers(&self, grants: &[Grant]) -> Result<(), Error> {
        for g in grants {
            let inside = match &self.rights {
                Rights::None => false,
                Rights::All => true,
                Rights::Sets(sets) => {
                    !sets.is_empty() && sets.iter().all(|s| s.iter().any(|h| h.includes(g)))
                }
            };
            if !inside {
                return Err(exceeds(g));
            }
        }
        Ok(())
    }

    /// The pools the caller may lease from: `None` for every pool (the
    /// bootstrap admin and `admin` on `*`), else the pools of its
    /// `jobs:lease` grants that every rights set allows.
    pub fn lease_pools(&self) -> Option<Vec<String>> {
        if self.can(Action::Admin, &Target::Installation) {
            return None;
        }
        let mut pools: Vec<String> = self
            .grants
            .iter()
            .filter_map(|g| match (&g.action, &g.resource) {
                (Action::JobsLease, Resource::Pool(p)) => Some(p.clone()),
                _ => None,
            })
            .filter(|p| self.can(Action::JobsLease, &Target::Pool(p)))
            .collect();
        pools.sort();
        pools.dedup();
        Some(pools)
    }
}

/// What two grants both allow, when it is itself a grant: the narrower
/// action on the narrower resource (a package-level `read` allows nothing
/// and is dropped).
fn meet(a: &Grant, b: &Grant) -> Option<Grant> {
    let action = if a.action.implies(b.action) {
        b.action
    } else if b.action.implies(a.action) {
        a.action
    } else {
        return None;
    };
    let resource = if a.resource.includes(&b.resource) {
        b.resource.clone()
    } else if b.resource.includes(&a.resource) {
        a.resource.clone()
    } else {
        return None;
    };
    if action == Action::Read && matches!(resource, Resource::Package(..)) {
        return None;
    }
    Some(Grant::new(action, resource))
}

/// Whether every grant in `grants` lies inside `rights` (an owner's
/// current rights, when issuing a token for them); else `403
/// auth.grant_exceeds_rights` naming the first that does not.
pub fn within(rights: &[Grant], grants: &[Grant]) -> Result<(), Error> {
    match grants
        .iter()
        .find(|g| !rights.iter().any(|h| h.includes(g)))
    {
        Some(g) => Err(exceeds(g)),
        None => Ok(()),
    }
}

/// `403 auth.forbidden {action, resource}`.
pub fn forbidden(a: Action, t: &Target) -> Error {
    Error::new(
        RegistryCode::AuthForbidden,
        "the credential does not allow this action here",
    )
    .with_detail(json!({ "action": a.as_str(), "resource": t.resource() }))
}

/// `403 auth.grant_exceeds_rights {grant}`.
pub fn exceeds(g: &Grant) -> Error {
    Error::new(
        RegistryCode::AuthGrantExceedsRights,
        "the grant is wider than the rights it would come from",
    )
    .with_detail(json!({ "grant": g.to_json() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::role::Role;

    fn g(a: &str, r: &str) -> Grant {
        Grant::parse(a, r, "g").unwrap()
    }

    const PRIVATE: Target<'static> = Target::Repo {
        org: "acme",
        repo: "internal",
        public: false,
    };

    fn pkg(package: &'static str) -> Target<'static> {
        Target::Package {
            org: "acme",
            repo: "internal",
            public: false,
            package,
        }
    }

    fn alice(grants: Vec<Grant>) -> Caller {
        let mut owner = Role::Reader
            .expand(&Resource::parse("acme/internal").unwrap())
            .unwrap();
        owner.extend(
            Role::Publisher
                .expand(&Resource::parse("acme/internal/acme*").unwrap())
                .unwrap(),
        );
        Caller::user(Principal::user("u1", Some("t1")), grants, owner)
    }

    #[test]
    fn effective_rights_are_token_grants_intersected_with_the_owner() {
        let c = alice(vec![
            g("read", "acme/*"),
            g("stage", "acme/*"),
            g("publish", "acme/*"),
        ]);
        assert!(c.can(Action::Read, &PRIVATE));
        assert!(c.can(Action::Stage, &pkg("acmeutils")));
        assert!(!c.can(Action::Stage, &pkg("othertool")), "owner lacks it");
        assert!(
            !c.can(
                Action::Read,
                &Target::Repo {
                    org: "acme",
                    repo: "other",
                    public: false
                }
            ),
            "the owner reads acme/internal only"
        );
        let narrow = alice(vec![g("read", "acme/internal")]);
        assert!(
            !narrow.can(Action::Stage, &pkg("acmeutils")),
            "token lacks it"
        );
        assert_eq!(
            narrow
                .require(Action::Stage, &pkg("acmeutils"))
                .unwrap_err()
                .code,
            RegistryCode::AuthForbidden
        );
        let none = Caller::user(
            Principal::user("u2", Some("t2")),
            vec![g("read", "beta/*")],
            vec![],
        );
        assert_eq!(
            none.require(Action::Stage, &pkg("acmeutils"))
                .unwrap_err()
                .code,
            RegistryCode::AuthUnauthorized,
            "no read on a private repository: the identical 401, not 403"
        );
    }

    #[test]
    fn gates_for_anonymous_workers_and_the_bootstrap_admin() {
        let public = Target::Repo {
            org: "acme",
            repo: "pub",
            public: true,
        };
        let anon = Caller::anonymous();
        assert!(anon.read_gate(&public).is_ok());
        assert_eq!(
            anon.read_gate(&PRIVATE).unwrap_err().code,
            RegistryCode::AuthUnauthorized
        );
        assert_eq!(
            anon.require(Action::Stage, &public).unwrap_err().code,
            RegistryCode::AuthUnauthorized
        );
        let worker = Caller::worker(
            Principal::worker_token("w1"),
            vec![g("jobs:lease", "pool/scanners")],
        );
        assert_eq!(
            worker.read_gate(&public).unwrap_err().code,
            RegistryCode::AuthUnauthorized
        );
        assert_eq!(worker.lease_pools(), Some(vec!["scanners".to_owned()]));
        assert_eq!(
            worker
                .require(Action::Admin, &Target::Installation)
                .unwrap_err()
                .code,
            RegistryCode::AuthForbidden
        );
        let admin = Caller::bootstrap_admin();
        assert!(admin.require(Action::Admin, &PRIVATE).is_ok());
        assert_eq!(admin.lease_pools(), None);
        assert_eq!(alice(vec![g("read", "acme/*")]).lease_pools(), Some(vec![]));
    }

    #[test]
    fn effective_grants_are_the_intersection() {
        // The token reads the whole organisation; the owner only
        // acme/internal: the credential reads acme/internal.
        let c = alice(vec![g("read", "acme/*"), g("admin", "acme/internal")]);
        assert_eq!(
            c.effective_grants(),
            vec![
                g("read", "acme/internal"),
                g("stage", "acme/internal/acme*"),
                g("publish", "acme/internal/acme*"),
                g("dist_tag", "acme/internal/acme*"),
            ]
        );
        assert_eq!(
            alice(vec![g("read", "acme/internal")]).effective_grants(),
            vec![g("read", "acme/internal")]
        );
        assert_eq!(
            alice(vec![g("read", "beta/*")]).effective_grants(),
            Vec::<Grant>::new()
        );
        assert_eq!(
            Caller::bootstrap_admin().effective_grants(),
            vec![g("admin", "*")]
        );
        let w = vec![g("jobs:lease", "pool/scanners")];
        assert_eq!(
            Caller::worker(Principal::worker_token("w"), w.clone()).effective_grants(),
            w
        );
    }

    #[test]
    fn issuing_is_bounded_by_effective_rights() {
        let c = alice(vec![g("read", "acme/*"), g("stage", "acme/internal")]);
        assert!(c.covers(&[g("read", "acme/internal")]).is_ok());
        assert!(c.covers(&[g("stage", "acme/internal/acme*")]).is_ok());
        let e = c.covers(&[g("stage", "acme/internal")]).unwrap_err();
        assert_eq!(e.code, RegistryCode::AuthGrantExceedsRights);
        assert_eq!(e.detail.unwrap()["grant"]["resource"], "acme/internal");
        assert!(
            Caller::bootstrap_admin()
                .covers(&[g("jobs:lease", "pool/x")])
                .is_ok()
        );
        assert!(Caller::anonymous().covers(&[g("read", "acme/x")]).is_err());
    }
}
