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

impl RowId {
    /// The version nibble of an id that carries an order: UUIDv8, the
    /// version RFC 9562 leaves to an application's own layout.
    pub const ORDERED_VERSION: char = '8';

    /// A new id that begins with `order` (its low 48 bits, big-endian, as
    /// a UUIDv7 begins with its time): ids of a higher order sort later as
    /// text, and two of one order differ in the rest.
    pub fn in_order(order: i64) -> Self {
        let mut b = *Uuid::now_v7().as_bytes();
        b[..6].copy_from_slice(&order.max(0).to_be_bytes()[2..]);
        b[6] = 0x80 | (b[6] & 0x0f);
        Self(Uuid::from_bytes(b))
    }

    /// The order an id made by [`RowId::in_order`] begins with; `None` for
    /// any other id.
    pub fn order(&self) -> Option<i64> {
        let b = self.0.as_bytes();
        (b[6] >> 4 == 8).then(|| b[..6].iter().fold(0, |n, x| n << 8 | i64::from(*x)))
    }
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
