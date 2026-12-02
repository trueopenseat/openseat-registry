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

#[cfg(test)]
mod tests {
    use super::*;
    use registry_types::Digest;
    use registry_types::id::VerdictId;

    fn v(adapter: &str, verdict: &str, status: &str, at: i64) -> Verdict {
        Verdict {
            id: VerdictId::new(),
            created_at: at,
            digest: Digest::from_bytes([1; 32]),
            adapter: adapter.into(),
            adapter_version: "1".into(),
            db_epoch: at.to_string(),
            status: status.into(),
            verdict: verdict.into(),
            job_id: None,
            envelope: serde_json::json!({}),
        }
    }

    fn decide(required: &[&str], verdicts: &[Verdict]) -> Outcome {
        let required: Vec<String> = required.iter().map(|s| (*s).to_owned()).collect();
        RequiredClean.decide(&PolicyInput {
            required: &required,
            verdicts,
        })
    }

    #[test]
    fn every_required_adapter_must_be_clean() {
        assert_eq!(decide(&["a"], &[]), Outcome::Pending);
        assert_eq!(
            decide(&["a"], &[v("a", "clean", "completed", 1)]),
            Outcome::Allow
        );
        assert_eq!(
            decide(&["a", "b"], &[v("a", "clean", "completed", 1)]),
            Outcome::Pending
        );
        assert_eq!(
            decide(
                &["a", "b"],
                &[
                    v("a", "malicious", "completed", 1),
                    v("b", "findings", "completed", 1)
                ]
            ),
            Outcome::Deny {
                adapters: vec!["a".into(), "b".into()]
            }
        );
        // An adapter nobody requires does not count either way.
        assert_eq!(
            decide(
                &["a"],
                &[
                    v("a", "clean", "completed", 1),
                    v("x", "malicious", "completed", 2)
                ]
            ),
            Outcome::Allow
        );
        // A failed or unsupported scan is no verdict.
        assert_eq!(
            decide(&["a"], &[v("a", "error", "failed", 1)]),
            Outcome::Pending
        );
    }

    #[test]
    fn the_latest_completed_verdict_wins() {
        let older_clean = v("a", "clean", "completed", 1);
        let newer_bad = v("a", "findings", "completed", 2);
        assert_eq!(
            decide(&["a"], &[newer_bad.clone(), older_clean.clone()]),
            Outcome::Deny {
                adapters: vec!["a".into()]
            }
        );
        let newest_clean = v("a", "clean", "completed", 3);
        assert_eq!(
            decide(&["a"], &[older_clean, newest_clean, newer_bad.clone()]),
            Outcome::Allow
        );
        // A later failed run does not undo a completed verdict.
        assert_eq!(
            decide(&["a"], &[newer_bad, v("a", "error", "failed", 9)]),
            Outcome::Deny {
                adapters: vec!["a".into()]
            }
        );
    }
}
