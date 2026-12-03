//! Project names: PEP 508 validity and PEP 503 normalisation.

/// Whether `raw` is a valid project name (PEP 508: ASCII letters and
/// digits, with `.`, `-` and `_` inside, at most 200 characters).
pub fn is_valid(raw: &str) -> bool {
    let b = raw.as_bytes();
    !b.is_empty()
        && b.len() <= 200
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c))
}

/// The PEP 503 normalised form: lowercase, every run of `.`, `-` and `_`
/// one `-`. `None` when `raw` is no valid name.
pub fn normalise(raw: &str) -> Option<String> {
    if !is_valid(raw) {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut in_run = false;
    for c in raw.chars() {
        if matches!(c, '.' | '-' | '_') {
            if !in_run {
                out.push('-');
            }
            in_run = true;
        } else {
            out.push(c.to_ascii_lowercase());
            in_run = false;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_normalise_per_pep_503() {
        for (raw, want) in [
            ("Acme_Utils", "acme-utils"),
            ("acme-utils", "acme-utils"),
            ("Acme.._--Utils", "acme-utils"),
            ("zope.interface", "zope-interface"),
            ("A", "a"),
        ] {
            assert_eq!(normalise(raw).as_deref(), Some(want), "{raw}");
        }
        for bad in ["", "-a", "a-", "a b", "a/b", "é", ".."] {
            assert_eq!(normalise(bad), None, "{bad}");
        }
    }
}
