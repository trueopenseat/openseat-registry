//! Types every registry crate shares: the error code table
//! (`error-codes.md`), ids, digests, names, lifecycle and job states,
//! principals and event type names (`events.yaml`).

pub mod code;
pub mod digest;
pub mod event;
pub mod id;
pub mod name;
pub mod state;
pub mod text;
pub mod time;

pub use code::RegistryCode;
pub use digest::Digest;
pub use state::{
    DecisionState, JobState, OrgState, Principal, PrincipalKind, RepoKind, RepoState, Transition,
    Visibility,
};
pub use time::Millis;

/// The registry's error envelope.
pub type Error = openseat_error::Error<RegistryCode>;
pub type Result<T> = std::result::Result<T, Error>;
