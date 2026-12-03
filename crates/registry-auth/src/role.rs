//! Roles: named grant sets bound to a user on a resource
//! (tokens-federation.yaml `roles`; AD-48).

use crate::grant::{Action, Grant, Resource};
use crate::invalid_grant;
use registry_types::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Admin,
    RepositoryMaintainer,
    PackageMaintainer,
    Publisher,
    Reader,
}

impl Role {
    pub const ALL: &'static [Role] = &[
        Role::Admin,
        Role::RepositoryMaintainer,
        Role::PackageMaintainer,
        Role::Publisher,
        Role::Reader,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::RepositoryMaintainer => "repository_maintainer",
            Role::PackageMaintainer => "package_maintainer",
            Role::Publisher => "publisher",
            Role::Reader => "reader",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.as_str() == text)
    }

    /// The grants of this role on `on`; a resource level the role does
    /// not take is `auth.invalid_grant`.
    pub fn expand(self, on: &Resource) -> Result<Vec<Grant>, Error> {
        use Action::*;
        let all = |actions: &[Action]| {
            actions
                .iter()
                .map(|a| Grant::new(*a, on.clone()))
                .collect::<Vec<_>>()
        };
        // Package-level roles read the whole repository: an index lists
        // every package, so read has no package level.
        let with_repo_read = |actions: &[Action]| match on {
            Resource::Package(o, r, _) | Resource::Repo(o, r) => {
                let mut g = vec![Grant::new(Read, Resource::Repo(o.clone(), r.clone()))];
                g.extend(all(actions));
                g
            }
            _ => all(actions),
        };
        let level = match on {
            Resource::Installation => 0,
            Resource::Org(_) => 1,
            Resource::Repo(..) => 2,
            Resource::Package(..) => 3,
            Resource::Pool(_) | Resource::Scanner(_) => 4,
        };
        let allowed: &[u8] = match self {
            Role::Admin => &[0, 1],
            Role::RepositoryMaintainer => &[2],
            Role::PackageMaintainer => &[3],
            Role::Publisher => &[2, 3],
            Role::Reader => &[0, 1, 2],
        };
        if !allowed.contains(&level) {
            return Err(invalid_grant(
                "resource",
                &format!("the {} role is not bound on {on}", self.as_str()),
            ));
        }
        Ok(match self {
            Role::Admin => all(&[Admin]),
            Role::RepositoryMaintainer => {
                all(&[Read, Stage, Publish, DistTag, Approve, Yank, Admin])
            }
            Role::PackageMaintainer => with_repo_read(&[Stage, Publish, DistTag, Approve, Yank]),
            Role::Publisher => {
                let mut g = with_repo_read(&[Stage, Publish, DistTag]);
                g.dedup();
                g
            }
            Role::Reader => all(&[Read]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::RegistryCode;

    fn r(text: &str) -> Resource {
        Resource::parse(text).unwrap()
    }

    fn shown(g: &[Grant]) -> Vec<String> {
        g.iter()
            .map(|g| format!("{} {}", g.action, g.resource))
            .collect()
    }

    #[test]
    fn roles_expand_to_their_grant_sets() {
        assert_eq!(shown(&Role::Admin.expand(&r("*")).unwrap()), ["admin *"]);
        assert_eq!(
            shown(&Role::Reader.expand(&r("acme/internal")).unwrap()),
            ["read acme/internal"]
        );
        assert_eq!(
            shown(&Role::Publisher.expand(&r("acme/internal/acme*")).unwrap()),
            [
                "read acme/internal",
                "stage acme/internal/acme*",
                "publish acme/internal/acme*",
                "dist_tag acme/internal/acme*"
            ]
        );
        assert_eq!(
            shown(&Role::Publisher.expand(&r("acme/internal")).unwrap()),
            [
                "read acme/internal",
                "stage acme/internal",
                "publish acme/internal",
                "dist_tag acme/internal"
            ]
        );
        assert_eq!(
            Role::PackageMaintainer
                .expand(&r("acme/internal/x*"))
                .unwrap()
                .len(),
            6
        );
        assert_eq!(
            Role::RepositoryMaintainer
                .expand(&r("acme/internal"))
                .unwrap()
                .len(),
            7
        );
    }

    #[test]
    fn a_role_off_its_levels_is_refused() {
        for (role, on) in [
            (Role::Admin, "acme/internal"),
            (Role::RepositoryMaintainer, "acme/*"),
            (Role::PackageMaintainer, "acme/internal"),
            (Role::Publisher, "acme/*"),
            (Role::Reader, "acme/internal/x*"),
            (Role::Reader, "pool/scanners"),
        ] {
            assert_eq!(
                role.expand(&r(on)).unwrap_err().code,
                RegistryCode::AuthInvalidGrant,
                "{role:?} {on}"
            );
        }
    }
}
