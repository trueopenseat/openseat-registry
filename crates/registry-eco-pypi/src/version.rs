//! PEP 440 versions: parsing with the specification's normalisations,
//! the canonical text, and the ordering installers use.

use std::cmp::Ordering;

/// A pre-release phase, in its order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Alpha,
    Beta,
    Rc,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Alpha => "a",
            Phase::Beta => "b",
            Phase::Rc => "rc",
        }
    }
}

/// One segment of a local version label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Local {
    Num(u64),
    Text(String),
}

/// A parsed PEP 440 version. Equality is PEP 440's, as the order's
/// (`1.0 == 1.0.0`), so `==`, sorting and deduplication agree.
#[derive(Clone, Debug)]
pub struct Version {
    pub epoch: u64,
    pub release: Vec<u64>,
    pub pre: Option<(Phase, u64)>,
    pub post: Option<u64>,
    pub dev: Option<u64>,
    pub local: Vec<Local>,
}

/// Reads a run of ASCII digits at the start of `s`: `Some(None)` when
/// there is none, `None` when the run does not fit a `u64` (such a
/// version is refused, never read as another one).
fn digits(s: &str) -> Option<(Option<u64>, &str)> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if end == 0 {
        return Some((None, s));
    }
    Some((Some(s[..end].parse().ok()?), &s[end..]))
}

/// Drops one optional separator (`.`, `-` or `_`).
fn sep(s: &str) -> &str {
    s.strip_prefix(['.', '-', '_']).unwrap_or(s)
}

impl Version {
    /// Parses `text` as PEP 440 allows it to be written (case, `v`
    /// prefix, separators and spelling variants), or `None`.
    pub fn parse(text: &str) -> Option<Version> {
        let lower = text.trim().to_ascii_lowercase();
        if lower.is_empty() || lower.len() > 128 {
            return None;
        }
        let mut s = lower.strip_prefix('v').unwrap_or(&lower);
        let (public, local_text) = match s.split_once('+') {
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
            let (n, rest) = digits(s)?;
            release.push(n?);
            s = rest;
            match s.strip_prefix('.') {
                Some(r) if r.starts_with(|c: char| c.is_ascii_digit()) => s = r,
                _ => break,
            }
        }
        let mut pre = None;
        let after_sep = sep(s);
        for (spelling, phase) in [
            ("alpha", Phase::Alpha),
            ("beta", Phase::Beta),
            ("preview", Phase::Rc),
            ("pre", Phase::Rc),
            ("rc", Phase::Rc),
            ("a", Phase::Alpha),
            ("b", Phase::Beta),
            ("c", Phase::Rc),
        ] {
            if let Some(rest) = after_sep.strip_prefix(spelling) {
                let rest = sep(rest);
                let (n, rest) = digits(rest)?;
                pre = Some((phase, n.unwrap_or(0)));
                s = rest;
                break;
            }
        }
        let mut post = None;
        if let Some(rest) = s.strip_prefix('-')
            && rest.starts_with(|c: char| c.is_ascii_digit())
        {
            let (n, rest) = digits(rest)?;
            post = n;
            s = rest;
        } else {
            let after_sep = sep(s);
            for spelling in ["post", "rev", "r"] {
                if let Some(rest) = after_sep.strip_prefix(spelling) {
                    let rest = sep(rest);
                    let (n, rest) = digits(rest)?;
                    post = Some(n.unwrap_or(0));
                    s = rest;
                    break;
                }
            }
        }
        let mut dev = None;
        let after_sep = sep(s);
        if let Some(rest) = after_sep.strip_prefix("dev") {
            let rest = sep(rest);
            let (n, rest) = digits(rest)?;
            dev = Some(n.unwrap_or(0));
            s = rest;
        }
        if !s.is_empty() {
            return None;
        }
        let mut local = Vec::new();
        if let Some(l) = local_text {
            for part in l.split(['.', '-', '_']) {
                if part.is_empty() || !part.chars().all(|c| c.is_ascii_alphanumeric()) {
                    return None;
                }
                local.push(if part.chars().all(|c| c.is_ascii_digit()) {
                    Local::Num(part.parse().ok()?)
                } else {
                    Local::Text(part.to_owned())
                });
            }
        }
        Some(Version {
            epoch,
            release,
            pre,
            post,
            dev,
            local,
        })
    }

    /// The normalised text (PEP 440 "Normalization").
    pub fn canonical(&self) -> String {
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
        if let Some((p, n)) = self.pre {
            out.push_str(&format!("{}{n}", p.as_str()));
        }
        if let Some(n) = self.post {
            out.push_str(&format!(".post{n}"));
        }
        if let Some(n) = self.dev {
            out.push_str(&format!(".dev{n}"));
        }
        if !self.local.is_empty() {
            let parts: Vec<String> = self
                .local
                .iter()
                .map(|l| match l {
                    Local::Num(n) => n.to_string(),
                    Local::Text(t) => t.clone(),
                })
                .collect();
            out.push('+');
            out.push_str(&parts.join("."));
        }
        out
    }

    /// Whether this is a pre- or development release.
    pub fn is_prerelease(&self) -> bool {
        self.pre.is_some() || self.dev.is_some()
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        fn release(r: &[u64]) -> &[u64] {
            let end = r.iter().rposition(|n| *n != 0).map_or(0, |i| i + 1);
            &r[..end]
        }
        // Pre: a dev release of the final sorts before every pre-release;
        // no pre-release sorts after all of them.
        fn pre_key(v: &Version) -> (i8, Option<(Phase, u64)>) {
            match (v.pre, v.post, v.dev) {
                (None, None, Some(_)) => (-1, None),
                (None, _, _) => (1, None),
                (Some(p), _, _) => (0, Some(p)),
            }
        }
        fn post_key(v: &Version) -> (i8, u64) {
            v.post.map_or((-1, 0), |n| (0, n))
        }
        fn dev_key(v: &Version) -> (i8, u64) {
            v.dev.map_or((1, 0), |n| (0, n))
        }
        fn local_cmp(a: &[Local], b: &[Local]) -> Ordering {
            for (x, y) in a.iter().zip(b) {
                let o = match (x, y) {
                    (Local::Num(m), Local::Num(n)) => m.cmp(n),
                    (Local::Text(m), Local::Text(n)) => m.cmp(n),
                    (Local::Num(_), Local::Text(_)) => Ordering::Greater,
                    (Local::Text(_), Local::Num(_)) => Ordering::Less,
                };
                if o != Ordering::Equal {
                    return o;
                }
            }
            a.len().cmp(&b.len())
        }
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| release(&self.release).cmp(release(&other.release)))
            .then_with(|| pre_key(self).cmp(&pre_key(other)))
            .then_with(|| post_key(self).cmp(&post_key(other)))
            .then_with(|| dev_key(self).cmp(&dev_key(other)))
            .then_with(|| local_cmp(&self.local, &other.local))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Version {}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The canonical text of `text`, or `None` when it is no PEP 440 version.
pub fn canonical(text: &str) -> Option<String> {
    Version::parse(text).map(|v| v.canonical())
}

/// Orders two version texts: PEP 440 when both parse, a parsed one above
/// one that does not, else by text.
pub fn order(a: &str, b: &str) -> Ordering {
    match (Version::parse(a), Version::parse(b)) {
        (Some(x), Some(y)) => x.cmp(&y).then_with(|| a.cmp(b)),
        (Some(_), None) => Ordering::Greater,
        (None, Some(_)) => Ordering::Less,
        (None, None) => a.cmp(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_normalise() {
        for (raw, want) in [
            ("1.0", "1.0"),
            ("v1.0", "1.0"),
            ("1.0A1", "1.0a1"),
            ("1.0-alpha.1", "1.0a1"),
            ("1.0.beta2", "1.0b2"),
            ("1.0c3", "1.0rc3"),
            ("1.0pre", "1.0rc0"),
            ("1.0-1", "1.0.post1"),
            ("1.0.rev2", "1.0.post2"),
            ("1.0post", "1.0.post0"),
            ("1.0-dev3", "1.0.dev3"),
            ("1!2.0", "1!2.0"),
            ("0!2.0", "2.0"),
            ("1.0+Ubuntu-1", "1.0+ubuntu.1"),
            ("01.002", "1.2"),
        ] {
            assert_eq!(canonical(raw).as_deref(), Some(want), "{raw}");
        }
        for bad in [
            "",
            "abc",
            "1.0+",
            "1..0",
            "1.0-",
            "1.0.x",
            "1.0+a/b",
            // A number past u64 is refused, never read as 0 or dropped.
            "1.0a99999999999999999999",
            "1.0-99999999999999999999",
            "1.0.post99999999999999999999",
            "1.0.dev99999999999999999999",
            "1.0+99999999999999999999",
        ] {
            assert_eq!(canonical(bad), None, "{bad}");
        }
    }

    #[test]
    fn pep_440_order() {
        let mut v = vec![
            "1.0.post1",
            "1.0",
            "1.0rc1",
            "1.0.dev1",
            "1.0a1",
            "1.0b1.dev1",
            "1.0b1",
            "1.0+local",
            "0.9",
            "1.0.1",
            "1!0.1",
            "1.0a1.post1",
        ];
        v.sort_by(|a, b| order(a, b));
        assert_eq!(
            v,
            [
                "0.9",
                "1.0.dev1",
                "1.0a1",
                "1.0a1.post1",
                "1.0b1.dev1",
                "1.0b1",
                "1.0rc1",
                "1.0",
                "1.0+local",
                "1.0.post1",
                "1.0.1",
                "1!0.1",
            ]
        );
        assert_eq!(
            order("1.0", "1.0.0"),
            Ordering::Less,
            "equal by PEP 440, then by text"
        );
        assert_eq!(
            Version::parse("1.0")
                .unwrap()
                .cmp(&Version::parse("1.0.0").unwrap()),
            Ordering::Equal
        );
        assert_eq!(order("1.10", "1.9"), Ordering::Greater);
        assert_eq!(
            Version::parse("1.0"),
            Version::parse("1.0.0"),
            "equality agrees with the order"
        );
        assert_ne!(Version::parse("1.0"), Version::parse("1.0.post0"));
        assert!(Version::parse("2.0rc1").unwrap().is_prerelease());
    }
}
