//! The registry store (spine AD-3, AD-4; arch-epic E01 AD-25..AD-29).
//!
//! [`repo`] holds the storage contract as traits per aggregate, in the Hub's
//! style. [`sql::SqlStore`] implements it over SQLite (WAL, one writer) and
//! Postgres with one body of portable SQL; dialect differences stay inside
//! it. [`conformance`] is the suite both backends pass.
//!
//! Every mutating method takes an [`model::Outbox`]: the change, its events
//! (each given the next global `seq`) and the jobs it enqueues commit in one
//! transaction, or none of them does.

pub mod conformance;
pub mod kinds;
pub mod level;
pub mod model;
pub mod repo;
pub mod sql;

pub use model::*;
pub use repo::{
    BootstrapRepo, BuildRepo, DownloadRepo, EventRepo, FederationRepo, FleetRepo, IdentityRepo,
    ImportRepo, IndexDocRepo, JobRepo, LeaseRepo, LifecycleRepo, LinkRepo, OrgRepo, PolicyRepo,
    RepositoryRepo, ScannerRepo, SeedRepo, SnapshotRepo, Store, StoreError, StoreMeta, StoreResult,
    TrustRepo, UpstreamRepo, VirtualRepo,
};
pub use sql::{Backend, SqlStore, StoreTarget, WriteGate};
