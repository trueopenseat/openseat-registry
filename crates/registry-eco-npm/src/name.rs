//! npm package names (validate-npm-package-name): `name` or
//! `@scope/name`, each part URL-safe. Names are case-sensitive and never
//! folded: the registry holds legacy names with capitals (`JSONStream`),
//! and a new upload must be lowercase ([`check_new`]).

/// The longest name npm accepts, scope included.
pub const MAX_LEN: usize = 214;

/// Whether `part` (a scope or a bare name) may appear in a name: not
/// empty, not starting with `.` or `_`, and only characters that
/// `encodeURIComponent` leaves alone.
fn part_ok(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with(['.', '_'])
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!*'()".contains(&b))
}

/// The name as the registry keys it, or `None` when npm would refuse it
/// (`@scope/name` or `name`, at most [`MAX_LEN`] bytes, neither part
/// `node_modules` nor `favicon.ico`).
pub fn normalise(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_LEN {
        return None;
    }
    let (scope, name) = split(raw);
    if let Some(s) = scope
        && !part_ok(s)
    {
        return None;
    }
    if !part_ok(name) || (scope.is_none() && matches!(name, "node_modules" | "favicon.ico")) {
        return None;
    }
    Some(raw.to_owned())
}

/// `(Some(scope), name)` of `@scope/name`, `(None, name)` otherwise. The
/// scope is given without its `@`.
pub fn split(name: &str) -> (Option<&str>, &str) {
    match name.strip_prefix('@').and_then(|r| r.split_once('/')) {
        Some((scope, rest)) => (Some(scope), rest),
        None => (None, name),
    }
}

/// The name without its scope: the stem of the package's tarball names
/// (`@acme/utils` → `utils`).
pub fn basename(name: &str) -> &str {
    split(name).1
}

/// The tarball's stored file name: `{basename}-{version}.tgz`.
pub fn tarball_name(name: &str, version: &str) -> String {
    format!("{}-{version}.tgz", basename(name))
}

/// Node's core modules (`require('module').builtinModules`, Node 22): a
/// new unscoped package may not take one's name, which `require` would
/// never reach.
const CORE_MODULES: &[&str] = &[
    "assert",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "domain",
    "events",
    "fs",
    "http",
    "http2",
    "https",
    "inspector",
    "module",
    "net",
    "os",
    "path",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "repl",
    "stream",
    "string_decoder",
    "sys",
    "timers",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
];

/// A name a client may publish now (validate-npm-package-name's
/// `validForNewPackages`): no capitals (npm refuses new names with them
/// since 2014; upstream names keep theirs), none of `~'!()*` in the name
/// after the scope, and no core module's name.
pub fn check_new(name: &str) -> Result<(), String> {
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(format!("`{name}`: new package names may not hold capitals"));
    }
    let (scope, base) = split(name);
    if base.contains(['~', '\'', '!', '(', ')', '*']) {
        return Err(format!(
            "`{name}`: new package names may not hold any of ~'!()*"
        ));
    }
    if scope.is_none() && CORE_MODULES.contains(&base) {
        return Err(format!("`{name}` is the name of a Node.js core module"));
    }
    Ok(())
}

/// The purl of a version (purl spec, npm: the scope is the namespace,
/// its `@` percent-encoded).
pub fn purl(name: &str, version: &str) -> String {
    match split(name) {
        (Some(scope), base) => format!("pkg:npm/%40{scope}/{base}@{version}"),
        (None, base) => format!("pkg:npm/{base}@{version}"),
    }
}

/// The name as the npm client writes it in a packument request:
/// `@scope%2fname`.
pub fn encoded(name: &str) -> String {
    match split(name) {
        (Some(scope), base) => format!("@{scope}%2f{base}"),
        (None, base) => base.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked_not_folded() {
        for ok in [
            "lodash",
            "@acme/utils",
            "JSONStream",
            "a.b-c_d~e",
            "@types/node",
            "x",
        ] {
            assert_eq!(normalise(ok).as_deref(), Some(ok), "{ok}");
        }
        for bad in [
            "",
            ".hidden",
            "_private",
            "@acme/",
            "@/x",
            "@acme",
            "a/b",
            "has space",
            "node_modules",
            "favicon.ico",
            "@a/b/c",
            "ü",
            "a%2fb",
        ] {
            assert!(normalise(bad).is_none(), "{bad}");
        }
        assert!(normalise(&"a".repeat(215)).is_none());
        assert_eq!(split("@acme/utils"), (Some("acme"), "utils"));
        assert_eq!(basename("@acme/utils"), "utils");
        assert_eq!(tarball_name("@acme/utils", "1.0.0"), "utils-1.0.0.tgz");
        assert_eq!(purl("@acme/utils", "1.0.0"), "pkg:npm/%40acme/utils@1.0.0");
        assert_eq!(purl("lodash", "4.17.21"), "pkg:npm/lodash@4.17.21");
        assert_eq!(encoded("@acme/utils"), "@acme%2futils");
        assert!(check_new("JSONStream").is_err());
        assert!(check_new("@acme/utils").is_ok());
        for bad in [
            "a~b",
            "it's",
            "wow!",
            "(x)",
            "@acme/st*r",
            "fs",
            "http",
            "child_process",
        ] {
            assert!(check_new(bad).is_err(), "{bad}");
        }
        for ok in ["@acme/fs", "fs-extra", "@ac~me/utils"] {
            assert!(check_new(ok).is_ok(), "{ok}");
        }
    }
}
