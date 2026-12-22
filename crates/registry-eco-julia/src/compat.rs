//! `[compat]` entries of a `Project.toml` (Pkg's `semver_spec`) as the
//! version ranges a registry's `Compat.toml` holds (Pkg's `VersionSpec`).
//!
//! A Project.toml entry is caret by default (`"1.6"` is `[1.6.0, 2)`), a
//! registry range is a pair of bounds whose missing parts are wildcards
//! (`"1.6.0 - 1"`), so the two never read alike: a project's text is
//! never copied into a registry. The forms are Pkg 1.13's: `^` and none
//! (caret), `~`, `=`, `>=`/`≥`, `<`, hyphen ranges `a - b`, and `,`
//! unions; a `v` before a version is allowed. Anything else is refused.

/// A version bound: zero to three parts; fewer parts leave the rest
/// open (`1` is `1.*.*`; none is `*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound(Vec<u64>);

impl Bound {
    fn text(&self) -> String {
        if self.0.is_empty() {
            return "*".to_owned();
        }
        self.0
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".")
    }

    /// The lowest version a lower bound admits and the highest an upper
    /// one does (`u64::MAX` for an open part), for ordering checks.
    fn low(&self) -> [u64; 3] {
        let mut v = [0; 3];
        v[..self.0.len()].copy_from_slice(&self.0);
        v
    }

    fn high(&self) -> [u64; 3] {
        let mut v = [u64::MAX; 3];
        v[..self.0.len()].copy_from_slice(&self.0);
        v
    }
}

/// One range `[lo, hi]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    pub lo: Bound,
    pub hi: Bound,
}

impl Range {
    /// The registry's text of the range: one bound when both are the
    /// same, else `lo - hi`.
    pub fn text(&self) -> String {
        if self.lo == self.hi {
            self.lo.text()
        } else {
            format!("{} - {}", self.lo.text(), self.hi.text())
        }
    }
}

/// The parts of a version written in a spec (`v` allowed before it): one
/// to three non-negative integers joined by `.`.
fn parts(text: &str) -> Option<Vec<u64>> {
    let t = text.strip_prefix('v').unwrap_or(text);
    if t.is_empty() {
        return None;
    }
    let p: Option<Vec<u64>> = t
        .split('.')
        .map(|s| {
            (!s.is_empty() && s.len() <= 9 && s.bytes().all(|c| c.is_ascii_digit()))
                .then(|| s.parse().ok())
                .flatten()
        })
        .collect();
    p.filter(|p| (1..=3).contains(&p.len()))
}

fn full(p: &[u64]) -> Vec<u64> {
    let mut v = p.to_vec();
    v.resize(3, 0);
    v
}

/// Pkg's `semver_interval`: caret (default) or tilde.
fn semver(op: &str, p: &[u64]) -> Result<Range, String> {
    let n = p.len();
    let v = full(p);
    if n == 3 && v == [0, 0, 0] {
        return Err("0.0.0 is not a version".to_owned());
    }
    let lo = Bound(v.clone());
    let hi = if op == "~" {
        if n >= 2 { vec![v[0], v[1]] } else { vec![v[0]] }
    } else if v[0] != 0 {
        vec![v[0]]
    } else if v[1] != 0 {
        vec![0, v[1]]
    } else {
        match n {
            1 => vec![0],
            2 => vec![0, 0],
            _ => vec![0, 0, v[2]],
        }
    };
    Ok(Range { lo, hi: Bound(hi) })
}

/// Pkg's `inequality_interval`.
fn inequality(op: &str, p: &[u64]) -> Result<Range, String> {
    let v = full(p);
    if p.len() == 3 && v == [0, 0, 0] {
        return Err("0.0.0 is not a version".to_owned());
    }
    match op {
        "=" => Ok(Range {
            lo: Bound(v.clone()),
            hi: Bound(v),
        }),
        ">=" | "≥" => Ok(Range {
            lo: Bound(v),
            hi: Bound(Vec::new()),
        }),
        "<" => {
            let hi = if v[2] != 0 {
                vec![v[0], v[1], v[2] - 1]
            } else if v[1] != 0 {
                vec![v[0], v[1] - 1]
            } else if v[0] != 0 {
                vec![v[0] - 1]
            } else {
                return Err("nothing is below 0".to_owned());
            };
            Ok(Range {
                lo: Bound(vec![0, 0, 0]),
                hi: Bound(hi),
            })
        }
        _ => Err(format!("`{op}` is not a version operator")),
    }
}

/// One term of a spec (no `,`).
fn term(t: &str) -> Result<Range, String> {
    let t = t.trim();
    if let Some((a, b)) = t.split_once(" - ") {
        let (lo, hi) = (
            parts(a.trim()).ok_or_else(|| format!("`{t}` is not a range"))?,
            parts(b.trim()).ok_or_else(|| format!("`{t}` is not a range"))?,
        );
        let (lo, hi) = (Bound(lo), Bound(hi));
        if lo.low() > hi.high() {
            return Err(format!("`{t}` is an empty range"));
        }
        return Ok(Range { lo, hi });
    }
    for op in [">=", "≥", "<", "="] {
        if let Some(rest) = t.strip_prefix(op) {
            let p = parts(rest.trim_start()).ok_or_else(|| format!("`{t}` is not a version"))?;
            return inequality(op, &p);
        }
    }
    let (op, rest) = match t.chars().next() {
        Some('^') => ("^", &t[1..]),
        Some('~') => ("~", &t[1..]),
        _ => ("^", t),
    };
    let p = parts(rest).ok_or_else(|| format!("`{t}` is not a version specifier"))?;
    semver(op, &p)
}

/// The ranges of a `[compat]` entry, in its order; `Err` says why it is
/// not one Pkg reads.
pub fn ranges(spec: &str) -> Result<Vec<Range>, String> {
    if spec.len() > 1024 {
        return Err("the compat entry is longer than 1024 bytes".to_owned());
    }
    spec.split(',').map(term).collect()
}

/// A `Compat.toml` value: one range's text, or several's.
pub fn registry_value(rs: &[Range]) -> serde_json::Value {
    match rs {
        [one] => serde_json::json!(one.text()),
        many => serde_json::json!(many.iter().map(Range::text).collect::<Vec<_>>()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(spec: &str) -> Vec<String> {
        ranges(spec)
            .unwrap_or_else(|e| panic!("{spec}: {e}"))
            .iter()
            .map(Range::text)
            .collect()
    }

    /// Pkg 1.13.5 `semver_spec` printed (`string.(spec.ranges)`); where
    /// Pkg simplifies a range (`0.0.0 - 0` as `0`), the registry text
    /// here is the same set, written unsimplified (checked against
    /// `VersionSpec` by julia_clients.rs).
    #[test]
    fn specs_read_as_pkg_reads_them() {
        for (spec, want) in [
            ("1", vec!["1.0.0 - 1"]),
            ("1.6", vec!["1.6.0 - 1"]),
            ("0.21", vec!["0.21.0 - 0.21"]),
            ("0.0.3", vec!["0.0.3"]),
            ("0.0", vec!["0.0.0 - 0.0"]),
            ("0", vec!["0.0.0 - 0"]),
            ("^1.2.3", vec!["1.2.3 - 1"]),
            ("~1.2.3", vec!["1.2.3 - 1.2"]),
            ("~1.2", vec!["1.2.0 - 1.2"]),
            ("~1", vec!["1.0.0 - 1"]),
            ("=1.2.3", vec!["1.2.3"]),
            ("=1.2", vec!["1.2.0"]),
            (">= 1.2", vec!["1.2.0 - *"]),
            ("≥0.3", vec!["0.3.0 - *"]),
            ("< 2", vec!["0.0.0 - 1"]),
            ("<1.2", vec!["0.0.0 - 1.1"]),
            ("<1.2.3", vec!["0.0.0 - 1.2.2"]),
            ("<0.0.1", vec!["0.0.0"]),
            ("1.2 - 2.3.4", vec!["1.2 - 2.3.4"]),
            ("1.2.3 - 1.2.3", vec!["1.2.3"]),
            ("0.21, 1", vec!["0.21.0 - 0.21", "1.0.0 - 1"]),
            ("v1.2", vec!["1.2.0 - 1"]),
            ("  1.2 ", vec!["1.2.0 - 1"]),
            ("0.2.1", vec!["0.2.1 - 0.2"]),
        ] {
            assert_eq!(texts(spec), want, "{spec}");
        }
    }

    #[test]
    fn what_pkg_refuses_is_refused() {
        for bad in [
            "",
            "*",
            "0.0.0",
            "^0.0.0",
            "~0.0.0",
            ">= 0.0.0",
            "< 0.0.0",
            "<0",
            "<0.0",
            "1.2,",
            "^1.2.3-pre",
            "1.2.3+b",
            "1.0.0-1.2.0",
            "2 - 1",
            "1.2.3.4",
            "x",
            "> 1",
        ] {
            assert!(ranges(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unions_are_arrays() {
        assert_eq!(
            registry_value(&ranges("1.6").unwrap()),
            serde_json::json!("1.6.0 - 1")
        );
        assert_eq!(
            registry_value(&ranges("0.21, 1").unwrap()),
            serde_json::json!(["0.21.0 - 0.21", "1.0.0 - 1"])
        );
    }
}
