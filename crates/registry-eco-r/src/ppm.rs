//! Posit Package Manager–compatible paths (story 5.3; E05 R5, UJ-7): a
//! second view over a `cran` repository's membership at
//! `__linux__/<distro>/<latest|YYYY-MM-DD>/src/contrib/…`, so a team
//! leaving PPM changes one URL. The index is the same for every caller
//! (the source `PACKAGES`, without `MD5sum`, as PPM's: a client may get a
//! binary under the same name); a download is the binary of the client's
//! target and R minor when the repository has one (named by the R
//! `User-Agent`, `R (<version> <platform> <arch> <os>)`, as PPM reads
//! it), else the source, with `X-Package-Type: binary|source`. The
//! selection is data the host evaluates (Host API 1 `prefer`); a
//! binary-capable request that gets the source records demand
//! (`binary.requested`, E06's on-demand tier).
//!
//! `__api__/repos/<id>/sysreqs` is PPM's system-requirements API, which
//! the host answers from the vendored r-hub rules (`json_api` `sysreqs`);
//! the repository id in the path is ignored (the repository is the path's).

use registry_repo::types::{
    BlobChoice, Method, Preference, Route, RouteKind, SNAPSHOT_PLACEHOLDER, UaRule,
};

/// PPM's distribution names and the E06 targets they map to (a fixed
/// table, documented with the route): `<target>-<arch>` is a binary
/// target directory (`ubuntu-24.04-x86_64`, `rhel-9-arm64`).
pub const DISTROS: &[(&str, &str)] = &[
    ("noble", "ubuntu-24.04"),
    ("jammy", "ubuntu-22.04"),
    ("rhel9", "rhel-9"),
    ("rhel8", "rhel-8"),
];

/// The architectures an R `User-Agent` names, and the target suffix and
/// PPM binary-tag suffix of each.
const ARCHES: &[(&str, &str, &str)] = &[("x86_64", "x86_64", ""), ("aarch64", "arm64", "-arm64")];

/// Every binary target the PPM paths name: each of [`DISTROS`] on each
/// architecture.
pub fn targets() -> impl Iterator<Item = String> {
    DISTROS.iter().flat_map(|(_, distro)| {
        ARCHES
            .iter()
            .map(move |(_, arch, _)| format!("{distro}-{arch}"))
    })
}

/// The `PACKAGES` of the PPM paths: the source stanzas without `MD5sum`
/// (a binary is served under the same name) and with
/// `SystemRequirements`, as PPM writes it.
pub const PPM_PACKAGES: &str = "ppm/src/contrib/PACKAGES";

/// The fields of a PPM `PACKAGES` stanza, in order.
pub const PPM_FIELDS: &[&str] = &[
    "Package",
    "Version",
    "Priority",
    "Depends",
    "Imports",
    "LinkingTo",
    "Suggests",
    "Enhances",
    "License",
    "License_is_FOSS",
    "License_restricts_use",
    "OS_type",
    "Archs",
    "NeedsCompilation",
    "SystemRequirements",
];

/// The `User-Agent` rule of R on Linux on `arch`: its R minor is the
/// capture `rminor`. R writes `R (4.5.1 x86_64-pc-linux-gnu x86_64
/// linux-gnu)`; clients prefix or suffix their own names (pak, renv), so
/// the rule matches anywhere in the header. R on another OS (Windows,
/// macOS) gets the source, as PPM answers it (review F40, recorded in
/// `ppm-session.json`).
fn r_user_agent(arch: &str) -> String {
    // Review F6: an R minor is `<1-9>.<0-99>`, so the demand keys a client
    // can name stay few.
    format!(r"R \((?P<rminor>[1-9]\.[0-9]{{1,2}})\.[0-9]{{1,4}} [^ ()]+ {arch} linux[^ ()]*\)")
}

/// The download choice of one distro: the binary for the client's arch
/// and R minor, else the source.
fn choice(distro: &str, target: &str) -> BlobChoice {
    let src = "{package}_{version}.tar.gz";
    BlobChoice {
        filename: src.to_owned(),
        headers: vec![("X-Package-Type".to_owned(), "source".to_owned())],
        prefer: ARCHES
            .iter()
            .map(|(ua_arch, arch, tag)| {
                let target = format!("{target}-{arch}");
                Preference {
                    // The rule is a constant of this crate (checked by its
                    // tests).
                    user_agent: UaRule::new(&r_user_agent(ua_arch))
                        .unwrap_or_else(|e| panic!("{e}")),
                    filename: format!("{target}/{{rminor}}/{src}"),
                    // In key order, as a manifest dict is read.
                    headers: vec![
                        (
                            "X-Package-Binary-Tag".to_owned(),
                            format!("{{rminor}}-{distro}{tag}"),
                        ),
                        ("X-Package-Type".to_owned(), "binary".to_owned()),
                    ],
                    demand: vec![
                        ("r_minor".to_owned(), "{rminor}".to_owned()),
                        ("target".to_owned(), target),
                    ],
                }
            })
            .collect(),
    }
}

/// The PPM-compatible routes of the `cran` type.
pub fn routes() -> Vec<Route> {
    let mut out = Vec::new();
    let get = |pattern: String, kind| Route {
        package: None,
        method: Method::Get,
        pattern,
        kind,
    };
    let doc = |key: &str| RouteKind::IndexDoc {
        key: key.to_owned(),
    };
    for (distro, target) in DISTROS {
        let base = format!("__linux__/{distro}/{{{SNAPSHOT_PLACEHOLDER}}}/src/contrib");
        let c = choice(distro, target);
        out.push(get(format!("{base}/PACKAGES"), doc(PPM_PACKAGES)));
        out.push(get(
            format!("{base}/PACKAGES.gz"),
            doc(&format!("{PPM_PACKAGES}.gz")),
        ));
        out.push(get(
            format!("{base}/Archive/{{package}}/"),
            doc("src/contrib/Archive/{package}/"),
        ));
        out.push(get(
            format!("{base}/{{package}}_{{version}}.tar.gz"),
            RouteKind::BlobChoice(Box::new(c.clone())),
        ));
        out.push(get(
            format!("{base}/Archive/{{package}}/{{package}}_{{version}}.tar.gz"),
            RouteKind::BlobChoice(Box::new(c)),
        ));
    }
    // PPM's binary repositories, which pak reads beside a `__linux__`
    // URL: `<latest|date>/bin/linux/<rminor>-<distro>[-arm64]/contrib/
    // <rminor>/`, a view of the canonical `bin/linux/<target>/<rminor>/`.
    for (distro, target) in DISTROS {
        for (_, arch, tag) in ARCHES {
            let base = format!(
                "{{{SNAPSHOT_PLACEHOLDER}}}/bin/linux/{{rminor}}-{distro}{tag}/contrib/{{rminor}}"
            );
            let canonical = format!("bin/linux/{target}-{arch}/{{rminor}}/src/contrib/PACKAGES");
            out.push(get(format!("{base}/PACKAGES"), doc(&canonical)));
            out.push(get(
                format!("{base}/PACKAGES.gz"),
                doc(&format!("{canonical}.gz")),
            ));
            out.push(get(
                format!("{base}/{{package}}_{{version}}.tar.gz"),
                RouteKind::BlobAt {
                    filename: format!("{target}-{arch}/{{rminor}}/{{package}}_{{version}}.tar.gz"),
                },
            ));
        }
    }
    let api = RouteKind::JsonApi {
        name: registry_repo::sysreqs::API_NAME.to_owned(),
    };
    for method in [Method::Get, Method::Post] {
        out.push(Route {
            package: None,
            method,
            pattern: "__api__/repos/{repo_id}/sysreqs".to_owned(),
            kind: api.clone(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn params(p: &[(&str, &str)]) -> BTreeMap<String, String> {
        p.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn every_choice_is_a_valid_declaration() {
        for r in routes() {
            if let RouteKind::BlobChoice(c) = &r.kind {
                c.check(&r.pattern).unwrap();
            }
        }
    }

    #[test]
    fn the_user_agent_names_the_binary() {
        let c = choice("noble", "ubuntu-24.04");
        let p = params(&[
            ("package", "acmeutils"),
            ("version", "1.2.0"),
            ("snapshot", "latest"),
        ]);
        let cases = [
            (
                "R (4.5.1 x86_64-pc-linux-gnu x86_64 linux-gnu)",
                Some((
                    "ubuntu-24.04-x86_64/4.5/acmeutils_1.2.0.tar.gz",
                    "4.5-noble",
                )),
            ),
            (
                "R (4.5.1 aarch64-unknown-linux-gnu aarch64 linux-gnu)",
                Some((
                    "ubuntu-24.04-arm64/4.5/acmeutils_1.2.0.tar.gz",
                    "4.5-noble-arm64",
                )),
            ),
            (
                "R/4.3.3 R (4.3.3 x86_64-pc-linux-gnu x86_64 linux-gnu) on behalf of pak",
                Some((
                    "ubuntu-24.04-x86_64/4.3/acmeutils_1.2.0.tar.gz",
                    "4.3-noble",
                )),
            ),
            (
                "pkgcache/2.2.4 R (4.3.3 x86_64-pc-linux-gnu x86_64 linux-gnu)",
                Some((
                    "ubuntu-24.04-x86_64/4.3/acmeutils_1.2.0.tar.gz",
                    "4.3-noble",
                )),
            ),
            ("curl/8.5.0", None),
            ("", None),
            ("R (4.5 x86_64-pc-linux-gnu x86_64 linux-gnu)", None),
            // Review F40: R on Windows and macOS gets the source, as PPM's.
            ("R (4.3.3 x86_64-w64-mingw32 x86_64 mingw32)", None),
            ("R (4.5.1 aarch64-apple-darwin20 aarch64 darwin20)", None),
            (
                "renv (1.3.1); R (4.5.1 x86_64-apple-darwin20 x86_64 darwin20)",
                None,
            ),
            (
                "renv (1.3.1); R (4.3.3 x86_64-pc-linux-gnu x86_64 linux-gnu)",
                Some((
                    "ubuntu-24.04-x86_64/4.3/acmeutils_1.2.0.tar.gz",
                    "4.3-noble",
                )),
            ),
            // Review F6: no R minor beyond `<1-9>.<0-99>`.
            ("R (4.123.0 x86_64-pc-linux-gnu x86_64 linux-gnu)", None),
            ("R (12.1.0 x86_64-pc-linux-gnu x86_64 linux-gnu)", None),
            ("R (0.5.0 x86_64-pc-linux-gnu x86_64 linux-gnu)", None),
        ];
        for (ua, want) in cases {
            let (pref, fallback) = c.candidates(&p, Some(ua));
            assert_eq!(fallback.filename, "acmeutils_1.2.0.tar.gz");
            assert_eq!(
                fallback.headers,
                [("X-Package-Type".to_owned(), "source".to_owned())]
            );
            match (pref, want) {
                (None, None) => {}
                (Some(pref), Some((file, tag))) => {
                    assert_eq!(pref.filename, file, "{ua}");
                    assert!(
                        pref.headers
                            .contains(&("X-Package-Binary-Tag".to_owned(), tag.to_owned())),
                        "{ua}"
                    );
                    assert_eq!(pref.demand["r_minor"], file.split('/').nth(1).unwrap());
                    assert_eq!(pref.demand["target"], file.split('/').next().unwrap());
                }
                (got, want) => panic!("{ua}: {got:?} for {want:?}"),
            }
        }
        assert!(c.candidates(&p, None).0.is_none());
    }
}
