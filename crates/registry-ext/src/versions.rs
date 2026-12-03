//! Version helpers (host-api-v1 Host functions): `semver` (Semantic
//! Versioning 2.0.0, npm and agent formats) and `pep440` (Python). Pure
//! functions over text; `None` for text that is not a version.

use serde_json::{Value, json};
use std::cmp::Ordering;

fn ordering(o: Ordering) -> Value {
    json!(match o {
        Ordering::Less => -1,
        Ordering::Equal => 0,
        Ordering::Greater => 1,
    })
}

/// `semver.parse(v)`: `{major, minor, patch, pre, build}` (`pre` and
/// `build` text, empty when absent).
pub fn semver_parse(v: &str) -> Option<Value> {
    let p = semver::Version::parse(v).ok()?;
    Some(json!({
        "major": i64::try_from(p.major).ok()?,
        "minor": i64::try_from(p.minor).ok()?,
        "patch": i64::try_from(p.patch).ok()?,
        "pre": p.pre.as_str(),
        "build": p.build.as_str(),
    }))
}

/// `semver.compare(a, b)`: -1, 0 or 1 by precedence (build metadata does
/// not count).
pub fn semver_compare(a: &str, b: &str) -> Option<Value> {
    let (a, b) = (
        semver::Version::parse(a).ok()?,
        semver::Version::parse(b).ok()?,
    );
    let o = (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| a.pre.cmp(&b.pre));
    Some(ordering(o))
}

/// A parsed PEP 440 version.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pep440 {
    epoch: u64,
    release: Vec<u64>,
    pre: Option<(u8, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    local: Vec<String>,
}

fn take_number(s: &str) -> (Option<u64>, &str) {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if end == 0 {
        return (None, s);
    }
    (s[..end].parse().ok(), &s[end..])
}

fn skip_sep(s: &str) -> &str {
    s.strip_prefix(['.', '-', '_']).unwrap_or(s)
}

fn parse_pep440(raw: &str) -> Option<Pep440> {
    let lower = raw.trim().to_ascii_lowercase();
    let mut s = lower.strip_prefix('v').unwrap_or(&lower);
    let (public, local) = match s.split_once('+') {
        Some((p, l)) => (p, Some(l)),
        None => (s, None),
    };
    s = public;
    let mut epoch = 0;
    if let Some((e, rest)) = s.split_once('!') {
        epoch = e.parse().ok()?;
        s = rest;
    }
    let mut release = Vec::new();
    loop {
        let (n, rest) = take_number(s);
        release.push(n?);
        s = rest;
        match s.strip_prefix('.') {
            Some(r) if r.starts_with(|c: char| c.is_ascii_digit()) => s = r,
            _ => break,
        }
    }
    let mut pre = None;
    let t = skip_sep(s);
    for (word, rank) in [
        ("alpha", 0u8),
        ("beta", 1),
        ("preview", 2),
        ("pre", 2),
        ("rc", 2),
        ("a", 0),
        ("b", 1),
        ("c", 2),
    ] {
        if let Some(rest) = t.strip_prefix(word) {
            let (n, rest) = take_number(skip_sep(rest));
            let rest = if n.is_none() { rest_or(t, word) } else { rest };
            pre = Some((rank, n.unwrap_or(0)));
            s = rest;
            break;
        }
    }
    let mut post = None;
    if let Some(rest) = s.strip_prefix('-')
        && rest.starts_with(|c: char| c.is_ascii_digit())
    {
        let (n, rest) = take_number(rest);
        post = n;
        s = rest;
    } else {
        let t = skip_sep(s);
        for word in ["post", "rev", "r"] {
            if let Some(rest) = t.strip_prefix(word) {
                let (n, after) = take_number(skip_sep(rest));
                post = Some(n.unwrap_or(0));
                s = if n.is_none() { rest } else { after };
                break;
            }
        }
    }
    let mut dev = None;
    let t = skip_sep(s);
    if let Some(rest) = t.strip_prefix("dev") {
        let (n, after) = take_number(skip_sep(rest));
        dev = Some(n.unwrap_or(0));
        s = if n.is_none() { rest } else { after };
    }
    if !s.is_empty() {
        return None;
    }
    let local = match local {
        None => Vec::new(),
        Some(l) => {
            let parts: Vec<String> = l.split(['.', '-', '_']).map(str::to_owned).collect();
            if parts
                .iter()
                .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_alphanumeric()))
            {
                return None;
            }
            parts
        }
    };
    Some(Pep440 {
        epoch,
        release,
        pre,
        post,
        dev,
        local,
    })
}

/// What follows `word` in `t` when no number does.
fn rest_or<'a>(t: &'a str, word: &str) -> &'a str {
    &t[word.len()..]
}

impl Pep440 {
    fn normalised(&self) -> String {
        let mut out = String::new();
        if self.epoch != 0 {
            out.push_str(&format!("{}!", self.epoch));
        }
        out.push_str(
            &self
                .release
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join("."),
        );
        if let Some((rank, n)) = self.pre {
            out.push_str(["a", "b", "rc"][usize::from(rank)]);
            out.push_str(&n.to_string());
        }
        if let Some(n) = self.post {
            out.push_str(&format!(".post{n}"));
        }
        if let Some(n) = self.dev {
            out.push_str(&format!(".dev{n}"));
        }
        if !self.local.is_empty() {
            out.push('+');
            out.push_str(&self.local.join("."));
        }
        out
    }

    fn cmp_key(&self, other: &Self) -> Ordering {
        let release = |r: &[u64]| {
            let mut r = r.to_vec();
            while r.len() > 1 && r.last() == Some(&0) {
                r.pop();
            }
            r
        };
        // A dev release with no pre or post sorts before any pre release.
        let pre = |v: &Pep440| -> (i8, u64) {
            match (v.pre, v.post, v.dev) {
                (None, None, Some(_)) => (-1, 0),
                (Some((r, n)), _, _) => (r as i8, n),
                (None, _, _) => (3, 0),
            }
        };
        let post = |v: &Pep440| v.post.map_or((0, 0), |n| (1, n));
        let dev = |v: &Pep440| v.dev.map_or((1, 0), |n| (0, n));
        let local = |a: &[String], b: &[String]| -> Ordering {
            for (x, y) in a.iter().zip(b) {
                let o = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(m), Ok(n)) => m.cmp(&n),
                    (Ok(_), Err(_)) => Ordering::Greater,
                    (Err(_), Ok(_)) => Ordering::Less,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                if o != Ordering::Equal {
                    return o;
                }
            }
            a.len().cmp(&b.len())
        };
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| release(&self.release).cmp(&release(&other.release)))
            .then_with(|| pre(self).cmp(&pre(other)))
            .then_with(|| post(self).cmp(&post(other)))
            .then_with(|| dev(self).cmp(&dev(other)))
            .then_with(|| local(&self.local, &other.local))
    }
}

/// `pep440.normalise(v)`: the normal form of a PEP 440 version.
pub fn pep440_normalise(v: &str) -> Option<Value> {
    parse_pep440(v).map(|p| Value::String(p.normalised()))
}

/// `pep440.compare(a, b)`: -1, 0 or 1 in PEP 440 order.
pub fn pep440_compare(a: &str, b: &str) -> Option<Value> {
    Some(ordering(parse_pep440(a)?.cmp_key(&parse_pep440(b)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_orders_by_precedence() {
        assert_eq!(semver_compare("1.0.0-alpha", "1.0.0").unwrap(), json!(-1));
        assert_eq!(semver_compare("1.0.0+a", "1.0.0+b").unwrap(), json!(0));
        assert_eq!(semver_compare("1.10.0", "1.9.0").unwrap(), json!(1));
        assert_eq!(semver_compare("1.0", "1.0.0"), None);
        assert_eq!(
            semver_parse("1.2.3-rc.1+b5").unwrap(),
            json!({"major": 1, "minor": 2, "patch": 3, "pre": "rc.1", "build": "b5"})
        );
    }

    #[test]
    fn pep440_normalises_and_orders() {
        for (raw, norm) in [
            ("1.0", "1.0"),
            ("v1.0", "1.0"),
            ("1.0-RC1", "1.0rc1"),
            ("1.0.alpha.2", "1.0a2"),
            ("1.0c3", "1.0rc3"),
            ("1.0-1", "1.0.post1"),
            ("1.0.post", "1.0.post0"),
            ("1.0rev2", "1.0.post2"),
            ("1.0.dev", "1.0.dev0"),
            ("2!1.0+Ubuntu-1", "2!1.0+ubuntu.1"),
        ] {
            assert_eq!(pep440_normalise(raw).unwrap(), json!(norm), "{raw}");
        }
        assert_eq!(pep440_normalise("1.0x"), None);
        assert_eq!(pep440_normalise("one"), None);
        let mut v = vec![
            "1.0.post1",
            "1.0",
            "1.0rc1",
            "1.0.dev0",
            "1.0a1",
            "1.0b2",
            "0.9",
            "1.0+local",
            "1!0.1",
        ];
        v.sort_by(|a, b| parse_pep440(a).unwrap().cmp_key(&parse_pep440(b).unwrap()));
        assert_eq!(
            v,
            [
                "0.9",
                "1.0.dev0",
                "1.0a1",
                "1.0b2",
                "1.0rc1",
                "1.0",
                "1.0+local",
                "1.0.post1",
                "1!0.1"
            ]
        );
        assert_eq!(pep440_compare("1.0", "1.0.0").unwrap(), json!(0));
    }
}
