//! The levels of the fleet floor (E06 story 6.7, rulings F535 to F539).
//!
//! A process's level is the newest migration it knows. The floor is the
//! highest `min_compatible` of the store: a process below it refuses to start,
//! and stops when it finds the floor raised past it. A feature whose data an
//! older process would misread names here the lowest level that reads it
//! right, and writes that data only through
//! [`crate::SqlStore`]'s `require_level`, which raises the floor to it first
//! or refuses.
//!
//! A level is the number of a migration that merged with, or after, the last
//! change of the gate the feature needs. A feature without a schema change
//! adds a migration that does nothing. Numbers are settled at merge, so
//! whoever renumbers a migration named here changes its constant; the test
//! below reads the files and fails otherwise.

/// `nodes`: every process at this level records itself and stops itself. A
/// store whose floor is at least this is *tracked*.
pub const FLEET: i64 = 28;

/// A built binary superseded by a rebuild (F536). An older process does not
/// judge, by a new verdict or policy, the bytes that dated views still serve.
pub const SUPERSESSION: i64 = FLEET;

/// A feature that waits for the fleet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Feature {
    pub name: &'static str,
    pub level: i64,
}

/// Every gated feature, as `GET /api/v1/fleet` lists them.
pub const FEATURES: &[Feature] = &[Feature {
    name: "supersession",
    level: SUPERSESSION,
}];

#[cfg(test)]
mod tests {
    use super::*;

    /// Each constant is the number of the migration it means, on both
    /// backends, and no feature is below the level that tracks the fleet.
    #[test]
    fn a_level_is_the_number_of_its_migration() {
        for (level, name) in [(FLEET, "fleet_nodes"), (SUPERSESSION, "fleet_nodes")] {
            for backend in ["sqlite", "postgres"] {
                let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("migrations")
                    .join(backend)
                    .join(format!("{level:04}_{name}.sql"));
                assert!(file.is_file(), "{} is not there", file.display());
            }
        }
        for backend in [crate::Backend::Sqlite, crate::Backend::Postgres] {
            let newest = crate::SqlStore::newest_migration(backend);
            for f in FEATURES {
                assert!((FLEET..=newest).contains(&f.level), "{f:?}");
            }
        }
    }
}
