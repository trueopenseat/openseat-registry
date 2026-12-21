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
}
