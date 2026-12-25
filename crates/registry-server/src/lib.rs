//! `openseat-registry`: one binary, two roles (spine AD-1). `serve --data
//! <dir>` with no config runs everything in one unprivileged process over
//! SQLite and a blob directory.

pub mod app;
pub mod bootstrap;
pub mod config;
pub mod extensions;
pub mod fleet;
pub mod http;
pub mod lease;
pub mod scheduler;

pub use app::{Running, start, start_with_apis, start_with_clock, start_with_types};
