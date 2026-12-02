//! The policy port (arch-epic E01 AD-31). E03 replaces the built-in policy.

use registry_store::Verdict;

/// What a policy decides for one decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Allow,
    Deny {
        adapters: Vec<String>,
    },
    NeedsReview,
    /// Not every required verdict is in yet.
    Pending,
}

/// What a policy sees: the required adapters and the digest's verdicts.
pub struct PolicyInput<'a> {
    pub required: &'a [String],
    pub verdicts: &'a [Verdict],
}

pub trait Policy: Send + Sync {
    /// The revision recorded on decisions it makes.
    fn revision(&self) -> String;
    fn decide(&self, input: &PolicyInput<'_>) -> Outcome;
}

/// `builtin:required-clean@1`: allow when every required adapter's latest
/// verdict is `clean`; deny when any is `findings` or `malicious`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequiredClean;

pub const BUILTIN_REVISION: &str = "builtin:required-clean@1";

impl Policy for RequiredClean {
    fn revision(&self) -> String {
        BUILTIN_REVISION.to_owned()
    }

    fn decide(&self, input: &PolicyInput<'_>) -> Outcome {
        let mut bad = Vec::new();
        for adapter in input.required {
            let latest = input
                .verdicts
                .iter()
                .filter(|v| &v.adapter == adapter && v.status == "completed")
                .max_by_key(|v| (v.created_at, v.id));
            match latest.map(|v| v.verdict.as_str()) {
                Some("clean") => {}
                Some("findings" | "malicious") => bad.push(adapter.clone()),
                _ => return Outcome::Pending,
            }
        }
        if bad.is_empty() {
            Outcome::Allow
        } else {
            Outcome::Deny { adapters: bad }
        }
    }
}
