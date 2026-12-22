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
    /// The adapter a worker answers for (story 3.3 review F11).
    Scanner(&'a str),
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
            Target::Scanner(s) => format!("scanner/{s}"),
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
        (Resource::Pool(a), Target::Pool(b)) | (Resource::Scanner(a), Target::Scanner(b)) => a == b,
        (Resource::Pool(_) | Resource::Scanner(_), _)
        | (_, Target::Pool(_) | Target::Scanner(_)) => false,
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
    /// A trusted-publishing token minted by `/oauth/token` from a `ci`
    /// federation rule (AD-54).
    Federated,
    /// A `hub_job` token minted from a `hub` rule (read only in E02).
    HubJob,
    /// A `julia_access` token minted at `refresh_url` (E09 story 9.1): a
    /// user's read, never the user (code review 9.1 F127). It reads what
    /// its grants and the owner's current rights both allow, and the
    /// identity API (`/tokens`, user self-service) does not take it.
    JuliaAccess,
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

    /// A `julia_access` token's caller (story 9.1): the owner's
    /// principal through the token, as [`Caller::user`], of kind
    /// [`CallerKind::JuliaAccess`].
    pub fn julia_access(principal: Principal, grants: Vec<Grant>, owner: Vec<Grant>) -> Self {
        Self {
            kind: CallerKind::JuliaAccess,
            ..Self::user(principal, grants, owner)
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

    /// A token minted from a federation rule: `grants` ∩ the rule's
    /// current grants (AD-50). `kind` is [`CallerKind::Federated`] or
    /// [`CallerKind::HubJob`].
    pub fn federated(
        kind: CallerKind,
        principal: Principal,
        grants: Vec<Grant>,
        rule: Vec<Grant>,
    ) -> Self {
        Self {
            principal,
            kind,
            rights: Rights::Sets(vec![grants.clone(), rule]),
            grants,
            expires_at: None,
            session_id: None,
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

    /// Whether the caller's credential names `stage` or `publish` on the
    /// repository of `t` or on a package in it, and its rights cover that
    /// grant: it was given the repository's name, so a refused upload or
    /// `publish` is a `403`, not the `401` of a stranger (story 2.3; a
    /// stage-only CI token asking to publish). Grants on `*` or `<org>/*`
    /// never count (they would tell existing private repositories from
    /// missing ones; review F1, AD-46).
    pub fn writes_in(&self, t: &Target) -> bool {
        let Some((org, repo, _)) = t.repository() else {
            return false;
        };
        if self.kind == CallerKind::Worker {
            return false;
        }
        self.grants.iter().any(|g| {
            matches!(g.action, Action::Stage | Action::Publish)
                && match &g.resource {
                    Resource::Repo(o, r) | Resource::Package(o, r, _) => o == org && r == repo,
                    _ => false,
                }
                && self.covers(std::slice::from_ref(g)).is_ok()
        })
    }

    /// The gate of a write to `t`: the read gate, or a caller that
    /// [`Caller::writes_in`] the repository. Index and download routes
    /// keep the plain read gate.
    pub fn write_gate(&self, t: &Target) -> Result<(), Error> {
        match self.read_gate(t) {
            Ok(()) => Ok(()),
            Err(_) if self.writes_in(t) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// The read gate (the write gate for `stage`, `publish` and
    /// `dist_tag`), then `a`
    /// on `t`: an anonymous caller gets `401`
    /// (so clients send their credential), anyone else lacking `a` gets
    /// `403 auth.forbidden {action, resource}`.
    pub fn require(&self, a: Action, t: &Target) -> Result<(), Error> {
        if self.is_anonymous() {
            return Err(unauthorized());
        }
        // Only an upload (`stage`), a release (`publish`) and `dist_tag`
        // (story crit 4; E08's route) take the write gate; every other
        // action needs `read` first (review F1).
        if matches!(a, Action::Stage | Action::Publish | Action::DistTag) {
            self.write_gate(t)?;
        } else {
            self.read_gate(t)?;
        }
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

impl Caller {
    /// The adapters the caller may announce and post scan results for:
    /// `None` for every adapter (the bootstrap admin and `admin` on `*`),
    /// else those of its `(jobs:lease, scanner/<name>)` grants that every
    /// rights set allows (story 3.3 review F11).
    pub fn lease_scanners(&self) -> Option<Vec<String>> {
        if self.can(Action::Admin, &Target::Installation) {
            return None;
        }
        let mut names: Vec<String> = self
            .grants
            .iter()
            .filter_map(|g| match (&g.action, &g.resource) {
                (Action::JobsLease, Resource::Scanner(s)) => Some(s.clone()),
                _ => None,
            })
            .filter(|s| self.can(Action::JobsLease, &Target::Scanner(s)))
            .collect();
        names.sort();
        names.dedup();
        Some(names)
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
        // Story 3.3 review F11: the adapters a worker answers for.
        assert_eq!(admin.lease_scanners(), None);
        let osv = Caller::worker(
            Principal::worker_token("w"),
            vec![
                g("jobs:lease", "pool/scanners"),
                g("jobs:lease", "scanner/osv"),
            ],
        );
        assert_eq!(osv.lease_scanners(), Some(vec!["osv".to_owned()]));
        assert_eq!(osv.lease_pools(), Some(vec!["scanners".to_owned()]));
        assert!(osv.can(Action::JobsLease, &Target::Scanner("osv")));
        assert!(!osv.can(Action::JobsLease, &Target::Scanner("stub")));
        assert_eq!(worker.lease_scanners(), Some(vec![]));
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

    #[test]
    fn a_stage_only_federated_token_stages_and_is_refused_the_rest() {
        let rule = vec![g("stage", "acme/internal/acmeutils")];
        let c = Caller::federated(
            CallerKind::Federated,
            Principal::federated("r1", "t1"),
            rule.clone(),
            rule,
        );
        assert!(c.require(Action::Stage, &pkg("acmeutils")).is_ok());
        for a in [Action::Publish, Action::DistTag] {
            let e = c.require(a, &pkg("acmeutils")).unwrap_err();
            assert_eq!(e.code, RegistryCode::AuthForbidden, "{a}");
            assert_eq!(e.detail.unwrap()["action"], a.as_str());
        }
        // It may not read the private repository: downloads and index
        // routes keep the read gate.
        assert_eq!(
            c.read_gate(&PRIVATE).unwrap_err().code,
            RegistryCode::AuthUnauthorized
        );
        assert_eq!(
            c.require(Action::Read, &PRIVATE).unwrap_err().code,
            RegistryCode::AuthUnauthorized
        );
        // Another repository is a stranger's 401.
        let other = Target::Package {
            org: "acme",
            repo: "other",
            public: false,
            package: "acmeutils",
        };
        assert_eq!(
            c.require(Action::Publish, &other).unwrap_err().code,
            RegistryCode::AuthUnauthorized
        );
        // The rule's current grants bound it: a rule narrowed to nothing
        // here leaves nothing.
        let narrowed = Caller::federated(
            CallerKind::Federated,
            Principal::federated("r1", "t1"),
            vec![g("stage", "acme/internal/acmeutils")],
            vec![g("stage", "acme/elsewhere/other")],
        );
        assert_eq!(
            narrowed
                .require(Action::Stage, &pkg("acmeutils"))
                .unwrap_err()
                .code,
            RegistryCode::AuthUnauthorized
        );
        // A worker token never passes the write gate.
        let w = Caller::worker(
            Principal::worker_token("w1"),
            vec![g("jobs:lease", "pool/scanners")],
        );
        assert!(!w.writes_in(&pkg("acmeutils")));
    }

    /// Review F1 (AD-46): only `stage`/`publish` named on the repository or
    /// a package in it pass the existence gate, and only for `stage` and
    /// `publish`; wider or other write grants keep the identical 401.
    #[test]
    fn only_repository_stage_and_publish_grants_pass_the_write_gate() {
        let fed = |gs: Vec<Grant>| {
            Caller::federated(
                CallerKind::Federated,
                Principal::federated("r1", "t1"),
                gs.clone(),
                gs,
            )
        };
        let unauthorised = |c: &Caller, a: Action| {
            c.require(a, &pkg("acmeutils")).unwrap_err().code == RegistryCode::AuthUnauthorized
        };
        // Org-wide or installation-wide write grants: a stranger's 401.
        for (a, r) in [
            ("stage", "acme/*"),
            ("publish", "*"),
            ("dist_tag", "acme/*"),
        ] {
            let c = fed(vec![g(a, r)]);
            assert!(!c.writes_in(&pkg("acmeutils")), "{a} {r}");
            assert!(unauthorised(&c, Action::Publish), "{a} {r}");
        }
        // Other actions named on the repository do not pass either.
        let c = fed(vec![g("dist_tag", "acme/internal")]);
        assert!(!c.writes_in(&pkg("acmeutils")));
        assert!(unauthorised(&c, Action::DistTag));
        let c = fed(vec![g("yank", "acme/internal")]);
        assert!(unauthorised(&c, Action::Yank));
        // `stage` on the repository passes for publish (and crit 4's
        // dist_tag), never for management actions.
        let c = fed(vec![g("stage", "acme/internal")]);
        for a in [Action::Publish, Action::DistTag] {
            assert_eq!(
                c.require(a, &pkg("acmeutils")).unwrap_err().code,
                RegistryCode::AuthForbidden,
                "{a}"
            );
        }
        for a in [Action::Yank, Action::Admin] {
            assert!(unauthorised(&c, a), "{a}");
        }
    }
}
