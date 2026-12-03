//! The words stored in state columns and sent in the API.

use serde::{Deserialize, Serialize};

macro_rules! words {
    ($($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal,)* })*) => {$(
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum $name {
            $( #[serde(rename = $text)] $variant, )*
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$variant,)*];

            pub const fn as_str(self) -> &'static str {
                match self { $($name::$variant => $text,)* }
            }

            pub fn parse(text: &str) -> Option<Self> {
                match text { $($text => Some($name::$variant),)* _ => None }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }
    )*};
}

words! {
    /// Repository kinds (spine AD-12).
    RepoKind { Hosted => "hosted", Proxy => "proxy", Virtual => "virtual", }
    /// Who may read a repository.
    Visibility { Public => "public", Private => "private", }
    /// Whether a repository takes writes.
    RepoState { Active => "active", ReadOnly => "read_only", Archived => "archived", }
    /// Whether an organisation is in use.
    OrgState { Active => "active", Disabled => "disabled", }
    /// Decision states: exactly the PRD lifecycle diagram.
    DecisionState {
        Staged => "staged",
        Scanning => "scanning",
        AwaitingReview => "awaiting_review",
        Published => "published",
        Quarantined => "quarantined",
        Rejected => "rejected",
        Yanked => "yanked",
    }
    /// Named lifecycle transitions (arch-epic E01, Lifecycle edges).
    Transition {
        Validate => "validate",
        RejectInvalid => "reject_invalid",
        Allow => "allow",
        NeedsReview => "needs_review",
        Deny => "deny",
        ScannerFailed => "scanner_failed",
        // malicious: a malicious verdict on a first scan (OQ-31; E03).
        Malicious => "malicious",
        Approve => "approve",
        ReviewReject => "review_reject",
        Quarantine => "quarantine",
        Clear => "clear",
        Yank => "yank",
        Unyank => "unyank",
    }
    /// Job states (arch-epic E01 AD-32).
    JobState {
        Queued => "queued",
        Leased => "leased",
        Done => "done",
        Failed => "failed",
        Dead => "dead",
    }
    /// Who acted (events.yaml `principal.kind`).
    PrincipalKind {
        Anonymous => "anonymous",
        BootstrapAdmin => "bootstrap_admin",
        System => "system",
        Worker => "worker",
        User => "user",
        Federated => "federated",
        HubWorkload => "hub_workload",
        Token => "token",
    }
}

/// Who acted: recorded on every event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub kind: PrincipalKind,
    pub id: Option<String>,
    /// The `osr_` token used, when one was (events.yaml E02
    /// `principal.token_id`); `None` for anonymous, system, the bootstrap
    /// admin and sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
}

impl Principal {
    pub fn anonymous() -> Self {
        Self {
            kind: PrincipalKind::Anonymous,
            id: None,
            token_id: None,
        }
    }

    pub fn system() -> Self {
        Self {
            kind: PrincipalKind::System,
            id: None,
            token_id: None,
        }
    }

    pub fn scheduler() -> Self {
        Self {
            kind: PrincipalKind::System,
            id: Some("scheduler".to_owned()),
            token_id: None,
        }
    }

    pub fn bootstrap_admin() -> Self {
        Self {
            kind: PrincipalKind::BootstrapAdmin,
            id: Some("bootstrap".to_owned()),
            token_id: None,
        }
    }

    /// An embedded adapter or other in-process worker, by name.
    pub fn worker(name: &str) -> Self {
        Self {
            kind: PrincipalKind::Worker,
            id: Some(name.to_owned()),
            token_id: None,
        }
    }

    /// A worker authenticated by its worker token (E02 AD-56): the id is
    /// the token's id.
    pub fn worker_token(token_id: &str) -> Self {
        Self {
            kind: PrincipalKind::Worker,
            id: Some(token_id.to_owned()),
            token_id: Some(token_id.to_owned()),
        }
    }

    /// A CI job through a token minted from federation rule `rule_id`
    /// (tokens-federation.yaml `x-principal.federated`).
    pub fn federated(rule_id: &str, token_id: &str) -> Self {
        Self {
            kind: PrincipalKind::Federated,
            id: Some(rule_id.to_owned()),
            token_id: Some(token_id.to_owned()),
        }
    }

    /// A Hub workload through a `hub_job` token of rule `rule_id`.
    pub fn hub_workload(rule_id: &str, token_id: &str) -> Self {
        Self {
            kind: PrincipalKind::HubWorkload,
            id: Some(rule_id.to_owned()),
            token_id: Some(token_id.to_owned()),
        }
    }

    /// A user, through one of their personal tokens.
    pub fn user(user_id: &str, token_id: Option<&str>) -> Self {
        Self {
            kind: PrincipalKind::User,
            id: Some(user_id.to_owned()),
            token_id: token_id.map(str::to_owned),
        }
    }

    pub fn is_anonymous(&self) -> bool {
        self.kind == PrincipalKind::Anonymous
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_round_trip() {
        for s in DecisionState::ALL {
            assert_eq!(DecisionState::parse(s.as_str()), Some(*s));
        }
        assert_eq!(
            serde_json::to_string(&DecisionState::AwaitingReview).unwrap(),
            "\"awaiting_review\""
        );
        assert_eq!(Transition::parse("allow"), Some(Transition::Allow));
        assert_eq!(RepoKind::parse("mirror"), None);
    }
}
