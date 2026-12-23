//! The R release table (OQ-3): each R minor and the day its `x.y.0`
//! release came out, shipped with the server and updated by release. A
//! package version gets binaries for the minor current on the day it was
//! first published and the two before it.

use registry_types::Millis;
use registry_types::time::parse_utc_date;

/// `(minor, release day of x.y.0)`, oldest first. Dates are R's own
/// announcements (r-project.org NEWS). [ASSUMPTION: 4.6.0 on 2026-04-24,
/// to confirm against the announcement when this table is next updated.]
pub const R_RELEASES: &[(&str, &str)] = &[
    ("4.0", "2020-04-24"),
    ("4.1", "2021-05-18"),
    ("4.2", "2022-04-22"),
    ("4.3", "2023-04-21"),
    ("4.4", "2024-04-24"),
    ("4.5", "2025-04-11"),
    ("4.6", "2026-04-24"),
];

/// How many minors a version is built for: the current one and two before.
pub const WINDOW: usize = 3;

/// A release table: minors with the time (UTC midnight) of their release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Releases(Vec<(String, Millis)>);

impl Default for Releases {
    fn default() -> Self {
        Self::parse(
            R_RELEASES
                .iter()
                .map(|(m, d)| ((*m).to_owned(), (*d).to_owned())),
        )
        .unwrap_or_else(|e| panic!("the shipped R release table: {e}"))
    }
}

/// Whether `s` is an R minor (`4.5`).
pub fn is_minor(s: &str) -> bool {
    matches!(s.split_once('.'), Some((a, b)) if !a.is_empty() && !b.is_empty()
        && a.len() <= 3 && b.len() <= 3
        && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit()))
}

fn minor_order(m: &str) -> (u32, u32) {
    let (a, b) = m.split_once('.').unwrap_or((m, "0"));
    (a.parse().unwrap_or(0), b.parse().unwrap_or(0))
}

impl Releases {
    /// A table from `(minor, YYYY-MM-DD)` pairs (an operator's
    /// `[build] r_releases`, or the shipped one).
    pub fn parse(pairs: impl IntoIterator<Item = (String, String)>) -> Result<Self, String> {
        let mut out = Vec::new();
        for (minor, day) in pairs {
            if !is_minor(&minor) {
                return Err(format!("`{minor}` is not an R minor (like 4.5)"));
            }
            let at = parse_utc_date(&day)
                .ok_or_else(|| format!("`{day}` (R {minor}) is not a YYYY-MM-DD date"))?;
            out.push((minor, at));
        }
        out.sort_by_key(|(m, _)| minor_order(m));
        if out.windows(2).any(|w| w[0].1 > w[1].1) {
            return Err("a later R minor cannot be released before an earlier one".to_owned());
        }
        Ok(Self(out))
    }

    /// R's current minor at `at` (the newest released by then) and its
    /// release day: OKR-2's "current R minor" (story 6.3 review F422),
    /// whether or not a target has an image for it.
    pub fn current(&self, at: Millis) -> Option<(String, Millis)> {
        self.0.iter().rev().find(|(_, day)| *day <= at).cloned()
    }

    /// The minors to build a version first published at `at` for: the
    /// newest released by then and the [`WINDOW`]` - 1` before it, oldest
    /// first. Empty before the first release in the table.
    pub fn window(&self, at: Millis) -> Vec<String> {
        let released: Vec<&String> = self
            .0
            .iter()
            .filter(|(_, day)| *day <= at)
            .map(|(m, _)| m)
            .collect();
        released[released.len().saturating_sub(WINDOW)..]
            .iter()
            .map(|m| (*m).clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: &str) -> Millis {
        parse_utc_date(day).unwrap()
    }

    #[test]
    fn the_window_is_current_and_two_before_at_first_publish() {
        let r = Releases::default();
        assert_eq!(r.window(at("2025-06-01")), ["4.3", "4.4", "4.5"]);
        assert_eq!(
            r.window(at("2025-04-11")),
            ["4.3", "4.4", "4.5"],
            "on the day"
        );
        assert_eq!(r.window(at("2025-04-10")), ["4.2", "4.3", "4.4"]);
        assert_eq!(r.window(at("2026-06-01")), ["4.4", "4.5", "4.6"]);
        assert_eq!(r.window(at("2020-05-01")), ["4.0"]);
        assert!(r.window(at("2019-01-01")).is_empty());
        assert_eq!(
            r.current(at("2026-06-01")),
            Some(("4.6".to_owned(), at("2026-04-24")))
        );
        assert_eq!(r.current(at("2026-04-23")).unwrap().0, "4.5");
        assert_eq!(r.current(at("2019-01-01")), None);
    }

    #[test]
    fn an_operator_table_is_checked() {
        let t = |v: &[(&str, &str)]| {
            Releases::parse(v.iter().map(|(a, b)| ((*a).to_owned(), (*b).to_owned())))
        };
        let r = t(&[
            ("4.3", "2023-04-21"),
            ("4.1", "2021-05-18"),
            ("4.2", "2022-04-22"),
        ])
        .unwrap();
        assert_eq!(r.window(at("2030-01-01")), ["4.1", "4.2", "4.3"]);
        assert!(t(&[("4", "2023-04-21")]).is_err());
        assert!(t(&[("4.3", "2023-13-01")]).is_err());
        assert!(t(&[("4.3", "2023-04-21"), ("4.4", "2022-01-01")]).is_err());
    }
}
