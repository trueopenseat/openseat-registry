//! System requirements (story 5.3; E05 R7, E06 R6): the vendored r-hub
//! rules (`data/sysreqs-rules.json`, r-hub/r-system-requirements at a
//! recorded commit, MIT) resolve a package's `SystemRequirements` text to
//! one distribution's system packages, as pak's own resolver does
//! (pkgdepends `sysreqs2_match`: a rule applies when any of its patterns
//! matches, ignoring case; its first dependency whose constraint names the
//! platform gives the packages). The host serves them on a type's
//! `json_api` route named [`API_NAME`]; E06's builds read the same rules.

use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::sync::OnceLock;

/// The `json_api` name the host serves from these rules.
pub const API_NAME: &str = "sysreqs";

/// The facts key a type fills with a file's system requirements text
/// (`facts.extra.system_requirements`).
pub const FACTS_KEY: &str = "system_requirements";

const VENDORED: &str = include_str!("../data/sysreqs-rules.json");

#[derive(Deserialize)]
struct RawFile {
    source: String,
    commit: String,
    date: String,
    systems: Vec<RawSystem>,
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
struct RawSystem {
    os: String,
    #[serde(default)]
    distribution: Option<String>,
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Deserialize)]
struct RawRule {
    name: String,
    patterns: Vec<String>,
    dependencies: Vec<RawDep>,
}

#[derive(Deserialize)]
struct RawDep {
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    pre_install: Vec<RawCommand>,
    #[serde(default)]
    post_install: Vec<RawCommand>,
    #[serde(default)]
    constraints: Vec<RawConstraint>,
}

/// A command as the rules write it: `{"command": …}` (or a bare string).
#[derive(Deserialize)]
#[serde(untagged)]
enum RawCommand {
    Text(String),
    Command { command: String },
}

impl RawCommand {
    fn text(self) -> String {
        match self {
            RawCommand::Text(t) | RawCommand::Command { command: t } => t,
        }
    }
}

#[derive(Deserialize)]
struct RawConstraint {
    os: String,
    #[serde(default)]
    distribution: Option<String>,
    #[serde(default)]
    versions: Option<Vec<String>>,
}

struct Dep {
    packages: Vec<String>,
    pre_install: Vec<String>,
    post_install: Vec<String>,
    constraints: Vec<RawConstraint>,
}

struct Rule {
    name: String,
    patterns: Vec<Regex>,
    deps: Vec<Dep>,
}

/// The vendored rule set.
pub struct Rules {
    version: String,
    systems: Vec<RawSystem>,
    rules: Vec<Rule>,
}

/// A distribution release the rules know: `ubuntu` `24.04`, `redhat` `9`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Platform {
    pub distribution: String,
    pub release: String,
}

/// What a requirements text needs on one platform.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolution {
    /// The rules that matched, by name.
    pub rules: Vec<String>,
    pub packages: Vec<String>,
    pub pre_install: Vec<String>,
    /// One install command for every package, if any.
    pub install_scripts: Vec<String>,
    pub post_install: Vec<String>,
}

/// The rules, parsed once. The vendored file is checked by this crate's
/// tests, so a parse failure here is a build defect.
pub fn rules() -> &'static Rules {
    static RULES: OnceLock<Rules> = OnceLock::new();
    RULES.get_or_init(|| Rules::parse(VENDORED).unwrap_or_else(|e| panic!("{e}")))
}

/// Whether `name` is a system package name a shell takes as one word:
/// `^[A-Za-z0-9._+:-]+$`, not starting with `-` (review F11).
fn package_is_plain(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b':' | b'-'))
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

impl Rules {
    fn parse(text: &str) -> Result<Self, String> {
        let raw: RawFile = serde_json::from_str(text).map_err(|e| format!("sysreqs rules: {e}"))?;
        let mut rules = Vec::with_capacity(raw.rules.len());
        for r in raw.rules {
            let patterns = r
                .patterns
                .iter()
                .map(|p| {
                    RegexBuilder::new(p)
                        .case_insensitive(true)
                        .build()
                        .map_err(|e| format!("sysreqs rule {}: pattern {p}: {e}", r.name))
                })
                .collect::<Result<Vec<_>, _>>()?;
            // Review F11: package names are joined into a shell command a
            // client runs as root, so each is one plain word.
            if let Some(bad) = r
                .dependencies
                .iter()
                .flat_map(|d| &d.packages)
                .find(|p| !package_is_plain(p))
            {
                return Err(format!(
                    "sysreqs rule {}: package name {bad:?} is not a plain package name",
                    r.name
                ));
            }
            let deps = r
                .dependencies
                .into_iter()
                .map(|d| Dep {
                    packages: d.packages,
                    pre_install: d.pre_install.into_iter().map(RawCommand::text).collect(),
                    post_install: d.post_install.into_iter().map(RawCommand::text).collect(),
                    constraints: d.constraints,
                })
                .collect();
            rules.push(Rule {
                name: r.name,
                patterns,
                deps,
            });
        }
        Ok(Self {
            version: format!(
                "{}@{} ({})",
                raw.source.trim_start_matches("https://github.com/"),
                &raw.commit[..raw.commit.len().min(12)],
                raw.date
            ),
            systems: raw.systems,
            rules,
        })
    }

    /// The rules version answers name: `r-hub/r-system-requirements@<commit> (<date>)`.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The platform a client names, canonical (`rhel` → `redhat`, `rocky`
    /// → `rockylinux`, `sles` → `sle`; Red Hat and Rocky by major
    /// version), if the rules support it.
    pub fn platform(&self, distribution: &str, release: &str) -> Option<Platform> {
        let d = distribution.trim().to_ascii_lowercase();
        let d = match d.as_str() {
            "rhel" => "redhat",
            "rocky" | "almalinux" => "rockylinux",
            "sles" => "sle",
            "opensuse-leap" | "opensuse-tumbleweed" => "opensuse",
            other => other,
        }
        .to_owned();
        let mut release = release.trim().to_ascii_lowercase();
        if matches!(d.as_str(), "redhat" | "rockylinux" | "centos") {
            release = release.split('.').next().unwrap_or("").to_owned();
        }
        self.systems
            .iter()
            .any(|s| {
                s.os == "linux"
                    && s.distribution.as_deref() == Some(d.as_str())
                    && s.versions.contains(&release)
            })
            .then_some(Platform {
                distribution: d,
                release,
            })
    }

    /// The system packages `text` (a `SystemRequirements` field) needs on
    /// `p`.
    pub fn resolve(&self, text: &str, p: &Platform) -> Resolution {
        self.resolve_all(&[text], p)
    }

    /// The system packages all of `texts` (the `SystemRequirements` fields
    /// of a package and of what is installed with it) need on `p`: the
    /// union, each rule and package once, in the order of the rules, so
    /// the order of the texts changes nothing. Each text is matched on its
    /// own: a pattern never matches across two of them.
    pub fn resolve_all(&self, texts: &[&str], p: &Platform) -> Resolution {
        let mut out = Resolution::default();
        let texts: Vec<&str> = texts
            .iter()
            .copied()
            .filter(|t| !t.trim().is_empty())
            .collect();
        if texts.is_empty() {
            return out;
        }
        for r in &self.rules {
            if !texts
                .iter()
                .any(|t| r.patterns.iter().any(|re| re.is_match(t)))
            {
                continue;
            }
            let applies = |c: &RawConstraint| {
                c.os == "linux"
                    && c.distribution.as_deref() == Some(p.distribution.as_str())
                    && c.versions.as_ref().is_none_or(|v| v.contains(&p.release))
            };
            let Some(dep) = r.deps.iter().find(|d| d.constraints.iter().any(applies)) else {
                continue;
            };
            out.rules.push(r.name.clone());
            for x in &dep.packages {
                push_unique(&mut out.packages, x.clone());
            }
            for x in &dep.pre_install {
                push_unique(&mut out.pre_install, x.clone());
            }
            for x in &dep.post_install {
                push_unique(&mut out.post_install, x.clone());
            }
        }
        if !out.packages.is_empty() {
            out.install_scripts
                .push(format!("{} {}", install_command(p), out.packages.join(" ")));
        }
        out
    }
}

/// The install command of a platform (pkgdepends `sysreqs2_cmds`).
pub fn install_command(p: &Platform) -> &'static str {
    match p.distribution.as_str() {
        "ubuntu" | "debian" => "apt-get install -y",
        "redhat" | "centos" if ["6", "7"].contains(&p.release.as_str()) => "yum install -y",
        "centos" => "yum install -y",
        "redhat" | "rockylinux" | "fedora" => "dnf install -y",
        "opensuse" | "sle" => "zypper --non-interactive install",
        "alpine" => "apk add --no-cache",
        _ => "",
    }
}

/// The `SystemRequirements` field of a DESCRIPTION-like text (pak's
/// `POST` body), its continuation lines joined.
pub fn requirements_field(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if inside {
                out.push(' ');
                out.push_str(line.trim());
            }
            continue;
        }
        inside = false;
        if let Some(v) = line.strip_prefix("SystemRequirements:") {
            inside = true;
            out.push_str(v.trim());
        }
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_vendored_rules_parse_and_name_their_version() {
        let r = rules();
        assert!(r.rules.len() >= 100, "{}", r.rules.len());
        assert_eq!(
            r.version(),
            "r-hub/r-system-requirements@6d64c7d98305 (2026-12-01)"
        );
    }

    #[test]
    fn libxml2_resolves_per_distribution() {
        let r = rules();
        let ubuntu = r.platform("ubuntu", "24.04").unwrap();
        let got = r.resolve("libxml2: libxml2-dev (deb), libxml2-devel (rpm)", &ubuntu);
        assert_eq!(got.packages, ["libxml2-dev"]);
        assert_eq!(got.install_scripts, ["apt-get install -y libxml2-dev"]);
        let rhel = r.platform("rhel", "9.4").unwrap();
        assert_eq!(rhel.distribution, "redhat");
        assert_eq!(rhel.release, "9");
        let got = r.resolve("LIBXML2", &rhel);
        assert_eq!(got.packages, ["libxml2-devel"]);
        assert_eq!(got.install_scripts, ["dnf install -y libxml2-devel"]);
        assert_eq!(r.resolve("", &rhel), Resolution::default());
        assert_eq!(r.resolve("nothing known here", &rhel).packages.len(), 0);
    }

    /// F512: the union over a package and what is installed with it.
    #[test]
    fn the_requirements_of_several_packages_are_their_union() {
        let r = rules();
        let p = r.platform("ubuntu", "24.04").unwrap();
        let (xml, uv, both) = ("libxml2 (>= 2.9)", "libuv", "libuv, libxml2");
        for one in [xml, uv, both, "", "nothing known here"] {
            assert_eq!(r.resolve_all(&[one], &p), r.resolve(one, &p), "{one}");
        }
        let union = r.resolve_all(&[xml, uv], &p);
        assert_eq!(union, r.resolve(both, &p), "in the order of the rules");
        let mut packages = union.packages.clone();
        packages.sort();
        assert_eq!(packages, ["libuv1-dev", "libxml2-dev"]);
        assert_eq!(union.rules.len(), 2, "{:?}", union.rules);
        assert_eq!(union.install_scripts.len(), 1, "one command");
        assert_eq!(r.resolve_all(&[uv, xml], &p), union, "texts reordered");
        assert_eq!(r.resolve_all(&[xml, "", uv, xml], &p), union, "duplicates");
        assert_eq!(r.resolve_all(&[], &p), Resolution::default());
        assert_eq!(r.resolve_all(&["", " "], &p), Resolution::default());
        // Never across two texts, whatever separates them.
        assert_eq!(
            r.resolve_all(&["lib", "xml2"], &p).packages,
            Vec::<String>::new()
        );
    }

    #[test]
    fn every_distribution_carries_the_rules_licence() {
        // Review F12: the rules are embedded in the binary, so their MIT
        // notice travels with every copy: NOTICE holds the text itself
        // (the tarball, deb and rpm ship NOTICE) and the image ships it.
        let licence = include_str!("../data/sysreqs-rules.LICENSE");
        let notice = include_str!("../../../NOTICE");
        assert!(
            notice.contains(licence.trim_end()),
            "NOTICE lacks the MIT text"
        );
        let image = include_str!("../../../packaging/oci/Containerfile");
        assert!(
            image.contains("COPY LICENSE NOTICE /usr/share/licenses/openseat-registry/"),
            "the image ships no notices"
        );
        let build = include_str!("../../../scripts/build-release.sh");
        assert!(build.contains(r#"install -m 0644 LICENSE NOTICE "$ctx/""#));
    }

    #[test]
    fn a_package_name_a_shell_would_split_is_refused() {
        // Review F11.
        let file = |pkg: &str| {
            serde_json::json!({
                "source": "https://github.com/r-hub/r-system-requirements",
                "commit": "0123456789abcdef",
                "date": "2026-12-01",
                "systems": [{"os": "linux", "distribution": "ubuntu", "versions": ["24.04"]}],
                "rules": [{
                    "name": "x",
                    "patterns": ["x"],
                    "dependencies": [{
                        "packages": [pkg],
                        "constraints": [{"os": "linux", "distribution": "ubuntu"}]
                    }]
                }]
            })
            .to_string()
        };
        assert!(Rules::parse(&file("libxml2-dev")).is_ok());
        assert!(Rules::parse(&file("libstdc++-devel")).is_ok());
        for bad in [
            "a; rm -rf /",
            "$(id)",
            "a b",
            "`id`",
            "-y",
            "",
            "a|b",
            "a\nb",
        ] {
            assert!(Rules::parse(&file(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn an_unknown_platform_is_none() {
        let r = rules();
        assert!(r.platform("ubuntu", "99.04").is_none());
        assert!(r.platform("windows", "11").is_none());
        assert!(r.platform("plan9", "4").is_none());
    }

    #[test]
    fn the_field_is_read_from_a_description_text() {
        let text = "Package: pkgdependssysreqs\nVersion: 1.0.0\nSystemRequirements: \n    libxml2\n    and GNU make\nNote: and thank you!\n";
        assert_eq!(requirements_field(text), "libxml2 and GNU make");
        assert_eq!(requirements_field("Package: x\n"), "");
    }
}
