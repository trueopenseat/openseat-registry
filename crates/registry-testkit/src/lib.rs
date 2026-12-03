//! Test fixtures (spine AD-23; arch-epic E01 AD-36): the native stub
//! repository type, stub archives, the embedded `none`-class stub
//! scanner adapter, and per-type conformance adapters for the snapshot
//! scenario harness. Compiled into `openseat-registry` only with feature
//! `test-fixtures`; never shipped.
//!
//! Stub archive: a `.tar.gz` holding `STUB.toml`
//! `{name, version, verdict? = "clean"|"findings"|"malicious", scan_delay_ms?,
//! finding_kind?, severity?, finding_id?}`.
//! The type parses `STUB.toml` and nothing else; it never executes or
//! extracts anything (INV-2).

pub mod adapter;
pub mod conformance;
pub mod stub;

pub use adapter::{Script, StubAdapter};
pub use conformance::{SnapshotAdapter, StubSnapshotAdapter, UpstreamItem, snapshot_adapter};
pub use stub::{
    STUB_MEDIA_TYPE, StubCodec, StubType, stub_archive, stub_archive_finding,
    stub_archive_licensed, tar_gz,
};
