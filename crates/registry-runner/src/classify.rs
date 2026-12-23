//! Build failure classes from a build's exit and log (E06 story 6.3, R8):
//! rule based, versioned with the runner ([`RULES_VERSION`]), each failure
//! naming the rule that classed it (`<version>:<rule>`), so a
//! misclassification found at triage points at its rule. The exit-based
//! rules (an engine's exit or a kill the runner did not make:
//! infrastructure, retried; the attempt's limit: timeout; the directory and
//! log limits, no binary: compile) are applied by the runner where it sees
//! them; [`failed_build`] classes a build script that exited non-zero, from
//! its log.

use registry_worker_kit::build::FailureClass;

/// The version of these rules. Raise it whenever a rule is added, removed
/// or changes what it matches.
pub const RULES_VERSION: &str = "1";

/// `<version>:<rule>`.
pub fn rule(name: &str) -> String {
    format!("{RULES_VERSION}:{name}")
}

/// One log rule: a line matches when it contains every needle of one of
/// `any` (case sensitive, as R and the toolchain print them).
struct LogRule {
    name: &'static str,
    class: FailureClass,
    any: &'static [&'static [&'static str]],
}

/// In order: the first rule a line of the log matches classes the build.
/// A missing R package comes first (a dependency's absence also breaks
/// what follows), then the system's missing headers, libraries and
/// configure checks; anything else is the package's code (compile, rule
/// `default`).
const LOG_RULES: &[LogRule] = &[
    LogRule {
        name: "dependency_unavailable",
        class: FailureClass::Dependency,
        any: &[
            &["ERROR: dependency", "is not available"],
            &["ERROR: dependencies", "are not available"],
            &["there is no package called"],
        ],
    },
    LogRule {
        name: "missing_header",
        class: FailureClass::SystemRequirement,
        any: &[&["fatal error:", ".h: No such file or directory"]],
    },
    LogRule {
        name: "missing_library",
        class: FailureClass::SystemRequirement,
        any: &[
            &["cannot find -l"],
            &["error while loading shared libraries"],
        ],
    },
    LogRule {
        name: "pkg_config",
        class: FailureClass::SystemRequirement,
        any: &[
            &["was not found in the pkg-config search path"],
            &["Package requirements (", "were not met"],
        ],
    },
    LogRule {
        name: "configure_check",
        class: FailureClass::SystemRequirement,
        any: &[
            &["configure: error:", "not found"],
            &["configure: error:", "cannot find"],
            &["configure: error:", "could not find"],
            &["configure: error:", "is required"],
        ],
    },
];

/// The class of a build whose script exited non-zero, and the rule that
/// chose it, from its log (its tail, as the runner keeps it).
pub fn failed_build(log: &str) -> (FailureClass, String) {
    for r in LOG_RULES {
        if log
            .lines()
            .any(|line| r.any.iter().any(|all| all.iter().all(|n| line.contains(n))))
        {
            return (r.class, rule(r.name));
        }
    }
    (FailureClass::Compile, rule("default"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lines as R, gcc, ld, pkg-config and autoconf print them.
    #[test]
    fn logs_class_their_failures() {
        let cases = [
            (
                "ERROR: dependency 'Rcpp' is not available for package 'x'",
                FailureClass::Dependency,
                "dependency_unavailable",
            ),
            (
                "ERROR: dependencies 'a', 'b' are not available for package 'x'",
                FailureClass::Dependency,
                "dependency_unavailable",
            ),
            (
                "Error in loadNamespace(x) : there is no package called 'cli'",
                FailureClass::Dependency,
                "dependency_unavailable",
            ),
            (
                "xml.c:3:10: fatal error: libxml/parser.h: No such file or directory",
                FailureClass::SystemRequirement,
                "missing_header",
            ),
            (
                "/usr/bin/ld: cannot find -lgdal: No such file or directory",
                FailureClass::SystemRequirement,
                "missing_library",
            ),
            (
                "Package libpq was not found in the pkg-config search path.",
                FailureClass::SystemRequirement,
                "pkg_config",
            ),
            (
                "configure: error: GEOS library not found",
                FailureClass::SystemRequirement,
                "configure_check",
            ),
            (
                "foo.c:1: error: expected ';' before '}' token",
                FailureClass::Compile,
                "default",
            ),
        ];
        for (log, class, name) in cases {
            let text = format!("== building\n{log}\nERROR: compilation failed for package 'x'\n");
            assert_eq!(failed_build(&text), (class, rule(name)), "{log}");
        }
        assert_eq!(rule("timeout"), "1:timeout");
    }

    /// Story 6.3 review: the rules are versioned with the runner. The
    /// digest of the log rules (order, names, classes, needles) is the one
    /// recorded for [`RULES_VERSION`]: a rule changed without raising the
    /// version (and recording the new digest) fails here.
    #[test]
    fn the_rules_match_their_version() {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        for r in LOG_RULES {
            h.update(format!("{}\0{:?}\0", r.name, r.class));
            for all in r.any {
                h.update(format!("{all:?}\0"));
            }
            h.update(b"\n");
        }
        let digest = hex::encode(h.finalize());
        let recorded = [(
            "1",
            "0f102f067c39e497daca349386127d550816717baa482717ac58346586cdde1f",
        )];
        let want = recorded
            .iter()
            .find(|(v, _)| *v == RULES_VERSION)
            .map(|(_, d)| *d);
        assert_eq!(
            Some(digest.as_str()),
            want,
            "the log rules changed: raise RULES_VERSION and record this digest for it"
        );
    }

    /// The first rule in order wins: a missing R package before the
    /// header its absence leaves missing.
    #[test]
    fn rules_apply_in_order() {
        let log = "fatal error: Rcpp.h: No such file or directory\n\
                   ERROR: dependency 'Rcpp' is not available\n";
        assert_eq!(
            failed_build(log),
            (FailureClass::Dependency, rule("dependency_unavailable"))
        );
    }
}
