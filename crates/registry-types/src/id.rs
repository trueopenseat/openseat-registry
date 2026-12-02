//! Entity ids: UUIDv7, stored and sent as text.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

macro_rules! ids {
    ($($(#[$m:meta])* $name:ident;)*) => {$(
        $(#[$m])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// A new, time-ordered id.
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }
            pub fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.hyphenated().fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;
            fn from_str(s: &str) -> Result<Self, uuid::Error> {
                Uuid::parse_str(s).map(Self)
            }
        }
    )*};
}

ids! {
    /// An organisation.
    OrgId;
    /// A repository.
    RepoId;
    /// An artifact: one file of one package version, with its digest.
    ArtifactId;
    /// A decision: the gate state of an artifact in a repository.
    DecisionId;
    /// A membership row.
    MembershipId;
    /// An event.
    EventId;
    /// A job.
    JobId;
    /// A verdict.
    VerdictId;
    /// A row of any other table that needs only a unique id.
    RowId;
}
