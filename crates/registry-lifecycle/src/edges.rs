//! The PRD lifecycle state diagram as named transitions (arch-epic E01
//! § Lifecycle edges). Nothing else moves a decision.

use registry_types::{DecisionState as S, Transition as T};

/// `(from, transition, to)`: exactly the PRD diagram's edges.
pub const EDGES: &[(S, T, S)] = &[
    (S::Staged, T::Validate, S::Scanning),
    (S::Staged, T::RejectInvalid, S::Rejected),
    (S::Scanning, T::Allow, S::Published),
    (S::Scanning, T::NeedsReview, S::AwaitingReview),
    (S::Scanning, T::Deny, S::Rejected),
    (S::Scanning, T::ScannerFailed, S::Quarantined),
    (S::AwaitingReview, T::Approve, S::Published),
    (S::AwaitingReview, T::ReviewReject, S::Rejected),
    (S::Published, T::Quarantine, S::Quarantined),
    (S::Quarantined, T::Clear, S::Published),
    (S::Published, T::Yank, S::Yanked),
    (S::Yanked, T::Unyank, S::Published),
];

/// Transitions an admin may ask for through the API in E01. E03 adds
/// `approve` and `review_reject` with its review queue.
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
        assert_eq!(table.len(), EDGES.len(), "one named transition per edge");
        let names: BTreeSet<T> = EDGES.iter().map(|(_, t, _)| *t).collect();
        assert_eq!(names.len(), T::ALL.len(), "every transition is used once");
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
