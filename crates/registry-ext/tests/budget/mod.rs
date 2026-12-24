//! Wall-clock budgets for tests, scaled to the machine as it is now.
//!
//! The wall clock is time passed, so on a loaded machine a script that does
//! nothing wrong can reach a shipped default. A test that is not about the
//! wall clock takes its limits from here: the shipped ones, with the wall
//! clock widened from a probe taken for that assertion. Every other limit
//! stays as shipped, and so do the defaults themselves.
#![allow(dead_code)]

use registry_ext::policy::PolicyLimits;
use registry_ext::{ExtLimits, StarlarkType};
use std::time::{Duration, Instant};

/// Load can rise right after a probe that met a quiet moment, so no budget
/// is below this.
const FLOOR: Duration = Duration::from_secs(10);

const PROBE: &str = r#"
repo_type(name = "budget", api = 1, media_types = ["application/x-budget"], purl_type = "generic",
          routes = [{"method": "GET", "pattern": "simple/", "kind": "index_doc", "key": "simple/"}])

def validate(u):
    pass

def facts(a):
    pass

def render_package(ctx, package, files):
    pass

def render_root(ctx, names):
    pass
"#;

/// Fifty times what loading a small script takes now.
pub fn wall() -> Duration {
    let mut limits = ExtLimits::default();
    limits.load.wall = Duration::from_secs(120);
    let started = Instant::now();
    StarlarkType::load("budget.star", PROBE, limits).unwrap();
    (started.elapsed() * 50).max(FLOOR)
}

/// `limits` with every wall clock widened to [`wall`].
pub fn widen(mut limits: ExtLimits) -> ExtLimits {
    let wall = wall();
    for l in [
        &mut limits.load,
        &mut limits.validate,
        &mut limits.facts,
        &mut limits.render_package,
        &mut limits.render_root,
    ] {
        l.wall = l.wall.max(wall);
    }
    limits
}

/// The shipped limits of a type, widened.
pub fn ext() -> ExtLimits {
    widen(ExtLimits::default())
}

/// The shipped limits of a policy script, widened.
pub fn policy() -> PolicyLimits {
    let wall = wall();
    let mut limits = PolicyLimits::default();
    limits.load.wall = limits.load.wall.max(wall);
    limits.decide.wall = limits.decide.wall.max(wall);
    limits
}
