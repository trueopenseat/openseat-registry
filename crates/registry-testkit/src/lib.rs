//! Test fixtures (spine AD-23; arch-epic E01 AD-36): the native stub
//! repository type, stub archives, and the embedded `none`-class stub
//! scanner adapter. Compiled into `openseat-registry` only with feature
//! `test-fixtures`; never shipped.
//!
//! Stub archive: a `.tar.gz` holding `STUB.toml`
//! `{name, version, verdict? = "clean"|"findings"|"malicious", scan_delay_ms?}`.
//! The type parses `STUB.toml` and nothing else; it never executes or
//! extracts anything (INV-2).

pub mod adapter;
pub mod stub;

pub use adapter::StubAdapter;
pub use stub::{STUB_MEDIA_TYPE, StubCodec, StubType, stub_archive, tar_gz};
