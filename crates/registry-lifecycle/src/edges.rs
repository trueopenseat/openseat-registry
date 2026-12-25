//! The PRD lifecycle state diagram as named transitions (arch-epic E01
//! § Lifecycle edges). Nothing else moves a decision. One diagram edge,
//! `scanning → quarantined`, has two named triggers (a failed required
//! scan, and a malicious verdict, OQ-31).

use registry_types::{DecisionState as S, Transition as T};

/// `(from, transition, to)`: exactly the PRD diagram's edges.
pub const EDGES: &[(S, T, S)] = &[
    (S::Staged, T::Validate, S::Scanning),
    (S::Staged, T::RejectInvalid, S::Rejected),
    (S::Scanning, T::Allow, S::Published),
    (S::Scanning, T::NeedsReview, S::AwaitingReview),
    (S::Scanning, T::Deny, S::Rejected),
    (S::Scanning, T::ScannerFailed, S::Quarantined),
    // The same diagram edge, named for its other trigger: a malicious
    // verdict on a first scan ends quarantined, not rejected (owner ruling
    // OQ-31; arch-epic E03 AD-64). A policy's denial of a built binary takes
    // it too (ruling F741b-2).
    (S::Scanning, T::Malicious, S::Quarantined),
    (S::AwaitingReview, T::Approve, S::Published),
    (S::AwaitingReview, T::ReviewReject, S::Rejected),
    (S::Published, T::Quarantine, S::Quarantined),
    (S::Quarantined, T::Clear, S::Published),
    (S::Published, T::Yank, S::Yanked),
    (S::Yanked, T::Unyank, S::Published),
];

/// Transitions an admin may ask for through `Lifecycle::transition`.
/// E03's `approve` and `review_reject` are not here: they go through
/// `Lifecycle::review`, which needs `approve` in scope (AD-66).
pub const ADMIN: &[T] = &[T::Quarantine, T::Clear, T::Yank, T::Unyank];

/// Where `t` leads from `from`, if that edge is in the diagram.
pub fn target(from: S, t: T) -> Option<S> {
    EDGES
        .iter()
        .find(|(f, tr, _)| *f == from && *tr == t)
        .map(|(_, _, to)| *to)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// The PRD v1.4.5 `stateDiagram-v2` of Shared nouns and seams, edge by
    /// edge (initial and final pseudo-states left out).
    const PRD_DIAGRAM: &[(&str, &str)] = &[
        ("staged", "scanning"),
        ("staged", "rejected"),
        ("scanning", "awaiting_review"),
        ("scanning", "published"),
        ("scanning", "rejected"),
        ("scanning", "quarantined"),
        ("awaiting_review", "published"),
        ("awaiting_review", "rejected"),
        ("published", "quarantined"),
        ("quarantined", "published"),
        ("published", "yanked"),
        ("yanked", "published"),
    ];

    #[test]
    fn the_edge_table_is_the_prd_diagram() {
        let table: BTreeSet<(&str, &str)> = EDGES
            .iter()
            .map(|(f, _, t)| (f.as_str(), t.as_str()))
            .collect();
        let prd: BTreeSet<(&str, &str)> = PRD_DIAGRAM.iter().copied().collect();
        assert_eq!(table, prd);
        // One named transition per edge, except scanning → quarantined,
        // which a failed scan and a malicious verdict both take (OQ-31).
        assert_eq!(table.len() + 1, EDGES.len());
        let shared: Vec<T> = EDGES
            .iter()
            .filter(|(f, _, t)| *f == S::Scanning && *t == S::Quarantined)
            .map(|(_, t, _)| *t)
            .collect();
        assert_eq!(shared, [T::ScannerFailed, T::Malicious]);
        let names: BTreeSet<T> = EDGES.iter().map(|(_, t, _)| *t).collect();
        assert_eq!(names.len(), EDGES.len(), "every transition is used once");
        assert_eq!(names.len(), T::ALL.len(), "and every transition is used");
    }

    #[test]
    fn off_diagram_edges_have_no_target() {
        assert_eq!(target(S::Staged, T::Allow), None, "staged -> published");
        assert_eq!(target(S::Published, T::Deny), None, "published -> rejected");
        assert_eq!(target(S::Rejected, T::Clear), None, "rejected is final");
        assert_eq!(target(S::Yanked, T::Quarantine), None);
        for (from, t, to) in EDGES {
            assert_eq!(target(*from, *t), Some(*to));
        }
    }
}
