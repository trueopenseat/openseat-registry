//! Dependency fields of a DESCRIPTION (`Depends`, `Imports`, `LinkingTo`):
//! the package names a build needs installed, minus R itself and the
//! packages every R image ships (base and recommended).

/// Base packages and the recommended ones R's own builds install.
pub const BUILT_IN: &[&str] = &[
    "base",
    "compiler",
    "datasets",
    "graphics",
    "grDevices",
    "grid",
    "methods",
    "parallel",
    "splines",
    "stats",
    "stats4",
    "tcltk",
    "tools",
    "utils",
    "boot",
    "class",
    "cluster",
    "codetools",
    "foreign",
    "KernSmooth",
    "lattice",
    "MASS",
    "Matrix",
    "mgcv",
    "nlme",
    "nnet",
    "rpart",
    "spatial",
    "survival",
];

/// The fields a build installs the packages of.
pub const FIELDS: &[&str] = &["Depends", "Imports", "LinkingTo"];

/// The package names of one dependency field (`R (>= 4.0), methods,
/// acmeutils (>= 1.0)` → `methods`, `acmeutils`), in order, without `R`.
pub fn names(field: &str) -> Vec<String> {
    field
        .split(',')
        .filter_map(|part| {
            let name = part
                .trim()
                .split(|c: char| c == '(' || c.is_whitespace())
                .next()
                .unwrap_or("")
                .trim();
            (!name.is_empty() && name != "R").then(|| name.to_owned())
        })
        .collect()
}

/// Whether every R image already has `name`.
pub fn built_in(name: &str) -> bool {
    BUILT_IN.contains(&name)
}

/// The packages `description` (the facts' `extra.description` object)
/// needs installed to build, in field order, each once, without the
/// built-in ones.
pub fn needed(description: &serde_json::Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in FIELDS {
        for n in names(description[*f].as_str().unwrap_or("")) {
            if !built_in(&n) && !out.contains(&n) {
                out.push(n);
            }
        }
    }
    out
}

/// The `LinkingTo` packages of `description`, without built-in ones.
pub fn linking_to(description: &serde_json::Value) -> Vec<String> {
    names(description["LinkingTo"].as_str().unwrap_or(""))
        .into_iter()
        .filter(|n| !built_in(n))
        .collect()
}

/// The install order of `root`'s closure (each package after its own
/// dependencies; story 6.2 schedules builds in this order) over `needs`
/// (each known package's dependency names), and the names it reaches that
/// `needs` does not hold. `root` is never its own dependency (story 6.1
/// review F83); a cycle is cut where it closes.
pub fn install_order(
    root: &str,
    root_needs: &[String],
    needs: &std::collections::BTreeMap<String, Vec<String>>,
) -> (Vec<String>, Vec<String>) {
    let mut order = Vec::new();
    let mut unresolved = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::from([root]);
    // (name, its dependencies are already on the stack)
    let mut stack: Vec<(&str, bool)> = root_needs
        .iter()
        .rev()
        .map(|n| (n.as_str(), false))
        .collect();
    while let Some((name, expanded)) = stack.pop() {
        if expanded {
            order.push(name.to_owned());
            continue;
        }
        if !seen.insert(name) {
            continue;
        }
        match needs.get(name) {
            None => unresolved.push(name.to_owned()),
            Some(deps) => {
                stack.push((name, true));
                for d in deps.iter().rev() {
                    if !seen.contains(d.as_str()) {
                        stack.push((d.as_str(), false));
                    }
                }
            }
        }
    }
    (order, unresolved)
}

/// Every package `name` depends on, directly or not, among `needs`.
pub fn reach(
    name: &str,
    needs: &std::collections::BTreeMap<String, Vec<String>>,
) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let mut stack: Vec<&str> = needs
        .get(name)
        .into_iter()
        .flatten()
        .map(String::as_str)
        .collect();
    while let Some(n) = stack.pop() {
        if n == name || !out.insert(n.to_owned()) {
            continue;
        }
        stack.extend(needs.get(n).into_iter().flatten().map(String::as_str));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dependency_fields_name_their_packages() {
        assert_eq!(
            names("R (>= 4.0), methods,\n acmeutils (>= 1.0) ,Rcpp"),
            ["methods", "acmeutils", "Rcpp"]
        );
        assert!(names("").is_empty());
        let d = serde_json::json!({
            "Depends": "R (>= 4.1), stats",
            "Imports": "acmeutils, xmltool (>= 1.0)",
            "LinkingTo": "Rcpp, acmeutils",
        });
        assert_eq!(needed(&d), ["acmeutils", "xmltool", "Rcpp"]);
        assert_eq!(linking_to(&d), ["Rcpp", "acmeutils"]);
    }

    /// Story 6.2's high-risk check, on a dry run: a 5,000-package closure
    /// (a seeded random DAG, up to 6 dependencies each, plus a cycle) is
    /// scheduled as the server does (a package's build is released only
    /// once every package it reaches is built) and every build starts
    /// after each of its dependencies' builds.
    #[test]
    fn a_five_thousand_package_closure_schedules_in_topological_order() {
        use std::collections::{BTreeMap, BTreeSet, HashMap};
        let n = 5_000usize;
        let mut seed: u64 = 0x006f_7372_5f36_2e32;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let name = |i: usize| format!("p{i}");
        let mut needs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for i in 0..n {
            let k = if i == 0 { 0 } else { (next() % 7) as usize };
            let mut d: Vec<String> = (0..k).map(|_| name((next() as usize) % i.max(1))).collect();
            d.dedup();
            needs.insert(name(i), d);
        }
        // A cycle (p1 needs p2 needs p1) is cut where it closes.
        needs.get_mut("p1").unwrap().push("p2".into());
        needs.get_mut("p2").unwrap().push("p1".into());
        let root_needs: Vec<String> = (n - 50..n).map(name).collect();
        let (order, unresolved) = install_order("root", &root_needs, &needs);
        assert!(unresolved.is_empty());
        let pos: HashMap<&str, usize> = order
            .iter()
            .enumerate()
            .map(|(i, p)| (p.as_str(), i))
            .collect();
        assert_eq!(pos.len(), order.len(), "each package once");
        for p in &order {
            for d in &needs[p] {
                let cyclic = (p == "p1" && d == "p2") || (p == "p2" && d == "p1");
                if !cyclic {
                    assert!(pos[d.as_str()] < pos[p.as_str()], "{d} before {p}");
                }
            }
        }
        // The scheduler: released when every reached package is built.
        let mut acyclic = needs.clone();
        acyclic.get_mut("p2").unwrap().retain(|d| d != "p1");
        let waits: HashMap<&str, BTreeSet<String>> = order
            .iter()
            .map(|p| (p.as_str(), reach(p, &acyclic)))
            .collect();
        let mut built: BTreeSet<String> = BTreeSet::new();
        let mut started: Vec<String> = Vec::new();
        while built.len() < order.len() {
            let ready: Vec<&String> = order
                .iter()
                .filter(|p| !built.contains(*p) && waits[p.as_str()].is_subset(&built))
                .collect();
            assert!(!ready.is_empty(), "the schedule never stalls");
            for p in ready.iter().take(4) {
                started.push((*p).clone());
            }
            for p in started.iter().skip(built.len()) {
                built.insert(p.clone());
            }
        }
        let at: HashMap<&str, usize> = started
            .iter()
            .enumerate()
            .map(|(i, p)| (p.as_str(), i))
            .collect();
        for p in &started {
            for d in &acyclic[p] {
                assert!(at[d.as_str()] < at[p.as_str()], "{d} built before {p}");
            }
        }
    }
}
