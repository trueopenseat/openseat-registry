//! The levels of the fleet floor (E06 story 6.7, rulings F535 to F539).
//!
//! A process's level is the newest migration it knows, unless the store has
//! a lower one that it does not: then the one before that. The floor is the
//! highest `min_compatible` of the store: a process below it refuses to start,
//! and stops when it finds the floor raised past it. A feature whose data an
//! older process would misread names here the lowest level that reads it
//! right, and writes that data only through
//! [`crate::SqlStore`]'s `require_level`, which raises the floor to it first
//! or refuses.
//!
//! A level is the number of a migration that merged with, or after, the last
//! change of the gate the feature needs, and that was then higher than every
//! number on main: merged below a higher one, it would stand for builds
//! without the gate too. `cargo xtask migrations` checks that in CI. A
//! feature without a schema change adds a migration that does nothing.
//! Numbers are settled at merge, so whoever renumbers a migration named here
//! changes its constant.
//!
//! A feature is listed in [`FEATURES`] by the change that brings its gate,
//! never before: a level that stands for a gate which this build does not
//! have would let nodes without it stay. `tests/fleet.rs` fails for a feature
//! that names no migration of its number, or has no test there that drives
//! its gate in this build.

/// `nodes`: every process at this level records itself and stops itself. A
/// store whose floor is at least this is *tracked*.
pub const FLEET: i64 = 30;

/// A feature that waits for the fleet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Feature {
    pub name: &'static str,
    pub level: i64,
    /// The migration whose number the level is, without its number.
    pub migration: &'static str,
}

/// Every gated feature of this build, as `GET /api/v1/fleet` lists them.
pub const FEATURES: &[Feature] = &[SUPERSESSION];

/// A rebuild replaces a published built binary under its file name (E06
/// story 6.7). The gate came with migration 0029 (`superseded_binaries`): a
/// dated view judges the old bytes by their own decision, and whatever judges
/// a digest reaches a superseded decision. A process that lacks it records
/// nothing in `nodes` either, so the level is the first that does.
pub const SUPERSESSION: Feature = Feature {
    name: "supersession",
    level: FLEET,
    migration: "fleet_nodes",
};
