//! A package's `Project.toml` (or `JuliaProject.toml`), as a registry
//! reads it: name, UUID and version, and per kind of dependency
//! (`deps`, `weakdeps`) the names and UUIDs with their `[compat]`
//! ranges. Compat entries for names that are neither (test `[extras]`)
//! are not the registry's and are dropped; `julia` is kept.

use crate::compat::{self, Range};
use crate::{bounds, name};
use std::collections::BTreeMap;

/// What the registry takes from a project file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    pub name: String,
    pub uuid: String,
    pub version: String,
    /// name → UUID.
    pub deps: BTreeMap<String, String>,
    pub weakdeps: BTreeMap<String, String>,
    /// name → ranges, for `julia`, deps and weakdeps.
    pub compat: BTreeMap<String, Vec<Range>>,
    /// The entries as written, for facts.
    pub compat_text: BTreeMap<String, String>,
}

/// Most a project file holds (the largest of 406 packages': 1 069 and
/// 103).
const MAX_VALUES: bounds::Toml = bounds::Toml {
    tokens: 16_384,
    tables: 2_048,
};

/// A project file's TOML.
pub fn table(text: &str) -> Result<toml::Table, String> {
    bounds::toml(text, MAX_VALUES)
}

fn field<'a>(t: &'a toml::Table, file: &str, key: &str) -> Result<&'a str, String> {
    match t.get(key) {
        Some(toml::Value::String(s)) => Ok(s),
        Some(_) => Err(format!("{file}: `{key}` is not a string")),
        None => Err(format!("{file} has no `{key}`")),
    }
}

fn dep_table(t: &toml::Table, file: &str, key: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let Some(v) = t.get(key) else {
        return Ok(out);
    };
    let tab = v
        .as_table()
        .ok_or_else(|| format!("{file}: `[{key}]` is not a table"))?;
    for (n, u) in tab {
        if !name::valid_name(n) {
            return Err(format!("{file}: `{n}` in `[{key}]` is not a package name"));
        }
        let u = u
            .as_str()
            .and_then(name::uuid)
            .ok_or_else(|| format!("{file}: `[{key}] {n}` is not a UUID"))?;
        out.insert(n.clone(), u);
    }
    Ok(out)
}

/// Parses a project file named `file`.
pub fn parse(file: &str, text: &str) -> Result<Project, String> {
    let t = table(text).map_err(|e| format!("{file} is not TOML: {e}"))?;
    let pname = field(&t, file, "name")?;
    if !name::valid_name(pname) {
        return Err(format!("{file}: `{pname}` is not a package name"));
    }
    let uuid = name::uuid(field(&t, file, "uuid")?)
        .ok_or_else(|| format!("{file}: `uuid` is not a UUID"))?;
    let version = field(&t, file, "version")?;
    if name::version(version).is_none() {
        return Err(format!(
            "{file}: version `{version}` is not major.minor.patch (Pkg registries hold no pre-release or build versions)"
        ));
    }
    let deps = dep_table(&t, file, "deps")?;
    let weakdeps = dep_table(&t, file, "weakdeps")?;
    // `julia` in `[compat]` is the Julia version (Pkg skips it as a
    // name): a dependency of that name would have its compat entry read
    // as the Julia version's (code review 9.1 F144).
    if deps.contains_key("julia") || weakdeps.contains_key("julia") {
        return Err(format!(
            "{file}: `julia` is not a dependency name (its `[compat]` entry is the Julia version)"
        ));
    }
    if let Some(n) = deps.keys().find(|n| weakdeps.contains_key(*n)) {
        return Err(format!("{file}: `{n}` is both a dep and a weak dep"));
    }
    if let Some((n, _)) = deps
        .iter()
        .chain(&weakdeps)
        .find(|(n, u)| **n == pname || **u == uuid)
    {
        return Err(format!("{file}: the package depends on itself (`{n}`)"));
    }
    let mut compat = BTreeMap::new();
    let mut compat_text = BTreeMap::new();
    if let Some(v) = t.get("compat") {
        let tab = v
            .as_table()
            .ok_or_else(|| format!("{file}: `[compat]` is not a table"))?;
        for (n, spec) in tab {
            let spec = spec
                .as_str()
                .ok_or_else(|| format!("{file}: `[compat] {n}` is not a string"))?;
            let rs = compat::ranges(spec).map_err(|e| format!("{file}: `[compat] {n}`: {e}"))?;
            if n == "julia" || deps.contains_key(n) || weakdeps.contains_key(n) {
                compat.insert(n.clone(), rs);
                compat_text.insert(n.clone(), spec.to_owned());
            }
        }
    }
    Ok(Project {
        name: pname.to_owned(),
        uuid,
        version: version.to_owned(),
        deps,
        weakdeps,
        compat,
        compat_text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
name = "AcmeUtils"
uuid = "7876AF07-990D-54B4-AB0E-23690620F79A"
version = "0.3.0"
authors = ["Ada"]

[deps]
AcmeCore = "11111111-2222-4333-8444-555555555555"
Dates = "ade2ca70-3891-5945-98fb-dc099432e06a"

[weakdeps]
Plots = "91a5bcdd-55d7-5caf-9e0b-520d859cae80"

[compat]
AcmeCore = "0.1"
Plots = "1.38"
Test = "1"
julia = "1.6"

[extras]
Test = "8dfed614-e22c-5e08-85e1-65c5234f0b40"
"#;

    #[test]
    fn a_project_reads_as_the_registry_wants() {
        let p = parse("Project.toml", OK).unwrap();
        assert_eq!(p.name, "AcmeUtils");
        assert_eq!(p.uuid, "7876af07-990d-54b4-ab0e-23690620f79a");
        assert_eq!(p.deps.len(), 2);
        assert_eq!(p.weakdeps.len(), 1);
        assert_eq!(
            p.compat.keys().collect::<Vec<_>>(),
            ["AcmeCore", "Plots", "julia"],
            "Test is an extra: not the registry's"
        );
        assert_eq!(p.compat["julia"][0].text(), "1.6.0 - 1");
    }

    #[test]
    fn bad_projects_are_refused() {
        for (bad, why) in [
            ("name = ", "TOML"),
            (
                "uuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"\nversion = \"0.3.0\"",
                "no `name`",
            ),
            ("name = \"A\"\nversion = \"0.3.0\"", "no `uuid`"),
            (
                "name = \"A\"\nuuid = \"x\"\nversion = \"0.3.0\"",
                "not a UUID",
            ),
            (
                "name = \"A.jl\"\nuuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"\nversion = \"0.3.0\"",
                "package name",
            ),
            (
                "name = \"A\"\nuuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"",
                "no `version`",
            ),
            (
                "name = \"A\"\nuuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"\nversion = \"0.3\"",
                "major.minor.patch",
            ),
            (
                "name = \"A\"\nuuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"\nversion = \"0.3.0\"\n[compat]\njulia = \"*\"",
                "compat",
            ),
            (
                "name = \"A\"\nuuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"\nversion = \"0.3.0\"\n[deps]\nB = \"nope\"",
                "not a UUID",
            ),
            (
                "name = \"A\"\nuuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"\nversion = \"0.3.0\"\n[deps]\nA = \"7876af07-990d-54b4-ab0e-23690620f79a\"",
                "itself",
            ),
            (
                "name = \"A\"\nuuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"\nversion = \"1.0.0-rc.1\"",
                "major.minor.patch",
            ),
            (
                "name = \"A\"\nuuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"\nversion = \"0.3.0\"\n[deps]\njulia = \"11111111-2222-4333-8444-555555555555\"",
                "not a dependency name",
            ),
            (
                "name = \"A\"\nuuid = \"7876af07-990d-54b4-ab0e-23690620f79a\"\nversion = \"0.3.0\"\n[weakdeps]\njulia = \"11111111-2222-4333-8444-555555555555\"",
                "not a dependency name",
            ),
        ] {
            let e = parse("Project.toml", bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }
}
