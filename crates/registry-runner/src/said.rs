//! What a package manager wrote, made fit to leave this host (E06 story
//! 6.5). Its output reaches the registry in the build log and in the
//! message of a failed attempt, and may quote a mirror's or a proxy's URL
//! with its credentials. The whole text is cleaned first and cut after: a
//! cut may never decide what is recognised as a credential.

use std::path::Path;

/// What stands for something removed.
const GONE: &str = "***";

/// Names whose value is removed, with the rest of its line.
const NAMES: &[&str] = &[
    "authorization",
    "password",
    "passwd",
    "passphrase",
    "username",
    "proxy-user",
    "proxy_user",
    "credential",
    "secret",
    "token",
    "apikey",
    "api-key",
    "api_key",
];

/// `text` without credentials and without control characters but newline
/// and tab. It removes too much rather than too little: of a word with an
/// `@`, all before the last one but the scheme (user names and passwords,
/// whatever they hold); a URL's query; long path segments that look like
/// keys; what follows `Basic` and `Bearer`; and the rest of a line after
/// one of [`NAMES`] and `=` or `:`.
pub fn redact(text: &str) -> String {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let line: String = line
            .chars()
            .filter(|c| *c == '\t' || !c.is_control())
            .collect();
        redact_line(&line, &mut out);
    }
    out
}

fn redact_line(line: &str, out: &mut String) {
    let lower = line.to_ascii_lowercase();
    let cut = NAMES
        .iter()
        .flat_map(|n| lower.match_indices(n).map(|(at, n)| at + n.len()))
        .filter_map(|end| value_after(line, end))
        .min();
    let (kept, dropped) = match cut {
        Some(at) => (&line[..at], true),
        None => (line, false),
    };
    let mut scheme = false;
    for word in kept.split_inclusive(char::is_whitespace) {
        let bare = word.trim_end();
        if scheme && !bare.is_empty() {
            out.push_str(GONE);
            scheme = false;
        } else {
            redact_word(bare, out);
            if !bare.is_empty() {
                let name = bare.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
                scheme = name.eq_ignore_ascii_case("basic") || name.eq_ignore_ascii_case("bearer");
            }
        }
        out.push_str(&word[bare.len()..]);
    }
    if dropped {
        out.push_str(GONE);
    }
}

/// Where the value of a name that ends at `end` starts: after the rest of
/// the name, quotes and spaces, and an `=` or a `:`.
fn value_after(line: &str, end: usize) -> Option<usize> {
    let rest = &line[end..];
    let sign = rest
        .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        .trim_start_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace());
    sign.starts_with(['=', ':'])
        .then(|| end + (rest.len() - sign.len()) + 1)
}

fn redact_word(word: &str, out: &mut String) {
    let rest = match word.rfind('@') {
        Some(at) => {
            if let Some(s) = word[..at].find("://") {
                out.push_str(&word[..s + 3]);
            }
            out.push_str(GONE);
            &word[at..]
        }
        None => word,
    };
    if !word.contains('/') {
        out.push_str(rest);
        return;
    }
    let (path, query) = match rest.find('?') {
        Some(q) => (&rest[..=q], q + 1 < rest.len()),
        None => (rest, false),
    };
    for (i, segment) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(if like_a_key(segment) { GONE } else { segment });
    }
    if query {
        out.push_str(GONE);
    }
}

/// Whether a path segment looks like a key rather than a name: long, one
/// run of letters and digits (no `.`, as a file or a host has), or a JWT.
fn like_a_key(segment: &str) -> bool {
    segment.starts_with("eyJ")
        || (segment.len() >= 20
            && !segment.contains('.')
            && segment.bytes().any(|b| b.is_ascii_digit())
            && segment.bytes().any(|b| b.is_ascii_alphabetic()))
}

/// The cleaned end of the file at `path`: of its last `window` bytes, whole
/// lines only. A first line whose beginning is not in the window is left
/// out, for what it holds cannot be told.
pub fn clean_end(path: &Path, window: usize) -> String {
    let whole = std::fs::metadata(path).is_ok_and(|m| m.len() <= window as u64);
    let text = crate::engine::tail(path, window);
    if whole {
        return redact(&text);
    }
    match text.split_once('\n') {
        Some((_, rest)) => format!("(the beginning is left out)\n{}", redact(rest)),
        None => "(left out: one line too long to check)".to_owned(),
    }
}

/// The last `lines` lines of `text`, at most `max` bytes of them.
pub fn end_of(text: &str, lines: usize, max: usize) -> String {
    let mut last: Vec<&str> = text.lines().rev().take(lines).collect();
    last.reverse();
    let text = last.join("\n");
    let mut from = text.len().saturating_sub(max);
    while !text.is_char_boundary(from) {
        from += 1;
    }
    text[from..].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every form a credential takes in what dnf, apt, curl and proxies
    /// print, with what may stay.
    #[test]
    fn credentials_are_removed_in_every_form() {
        for (said, kept) in [
            (
                "Curl error (56): for https://us3r:s3cret@mirror.example/el9/repodata/repomd.xml [HTTP code 403]",
                "Curl error (56): for https://***@mirror.example/el9/repodata/repomd.xml [HTTP code 403]",
            ),
            // A password with characters that end other URL parsers.
            (
                "Err:1 http://us3r:s3cr/et:s3cret@m/x",
                "Err:1 http://***@m/x",
            ),
            ("at http://us3r:s3cret@x@m:80/y", "at http://***@m:80/y"),
            (
                "\"http://us3r:s3'cret@proxy:3128\";",
                "\"http://***@proxy:3128\";",
            ),
            // A user name or token alone; no scheme.
            (
                "https://s3cret@mirror/x failed",
                "https://***@mirror/x failed",
            ),
            (
                "resolve proxy: us3r:s3cret@proxy:3128",
                "resolve proxy: ***@proxy:3128",
            ),
            // Several URLs in a word.
            ("https://m/a,https://us3r:s3cret@n/b", "https://***@n/b"),
            // Queries, and keys in a path.
            (
                "GET https://m/x.rpm?sig=s3cret&e=1",
                "GET https://m/x.rpm?***",
            ),
            (
                "https://m/s3cret0s3cret0s3cret0/Packages/a.rpm",
                "https://m/***/Packages/a.rpm",
            ),
            ("https://m/eyJhbGci.s3cret.x/a", "https://m/***/a"),
            // Headers and settings.
            (
                "> Proxy-Authorization: Basic s3cret",
                "> Proxy-Authorization:***",
            ),
            ("sent Basic s3cret to m", "sent Basic *** to m"),
            ("'Bearer s3cret' refused", "'Bearer *** refused"),
            ("proxy_password=s3cret s3cret", "proxy_password=***"),
            ("Proxy_Username = us3r", "Proxy_Username =***"),
            ("X-Auth-Token: s3cret", "X-Auth-Token:***"),
            ("{\"password\": \"s3cret\"}", "{\"password\":***"),
        ] {
            assert_eq!(redact(said), kept);
            assert!(!kept.contains("s3cret") && !kept.contains("us3r"));
        }
        // What an operator needs stays.
        for plain in [
            "Error: Unable to find a match: libxml2-devel",
            "E: Unable to locate package libxml2-dev",
            " - nothing provides libudunits2.so.0()(64bit) needed by udunits2-devel-2.2.28-5.el9.x86_64 from epel",
            "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/repodata/repomd.xml: Status code: 404",
        ] {
            assert_eq!(redact(plain), plain);
        }
    }

    #[test]
    fn control_characters_are_removed_but_newline_and_tab() {
        assert_eq!(
            redact("a\u{1b}[31mb\0c\td\r\ne\rf\u{85}\u{7f}é"),
            "a[31mbc\td\ne\nfé"
        );
        // A control character inside a credential hides nothing.
        assert_eq!(redact("http://u:s3\0cret@m/x"), "http://***@m/x");
    }

    /// The cut, at every position of a URL with credentials: of the window
    /// that is read, and of the message that is kept.
    #[test]
    fn no_cut_leaves_a_part_of_a_credential() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let line = "Error: https://us3r:s3cret-péss@mirror.example/a failed";
        for after in ["\n", "\nlast line\n"] {
            let text = format!("first line\n{line}{after}");
            std::fs::write(&path, &text).unwrap();
            for window in 1..=text.len() + 1 {
                let said = clean_end(&path, window);
                for part in ["us3r", "s3cret", "cret", "éss", "ss@", ":"] {
                    let found = said.replace("https://***@", "").replace("Error: ", "");
                    let found = found.replace("(left out: one", "");
                    assert!(!found.contains(part), "{window}: {part}: {said:?}");
                }
            }
            let clean = redact(&text);
            for max in 0..=clean.len() + 1 {
                let said = end_of(&clean, 20, max);
                assert!(said.len() <= max, "{max}: {said:?}");
                assert!(!said.contains("s3cret") && !said.contains("us3r"));
            }
        }
        // One line longer than the window.
        std::fs::write(&path, format!("{line}{}", "x".repeat(500))).unwrap();
        assert_eq!(
            clean_end(&path, 480),
            "(left out: one line too long to check)"
        );
    }

    #[test]
    fn the_end_is_bounded_in_lines_and_bytes() {
        let text = "é\n".repeat(50);
        assert_eq!(end_of(&text, 3, 100), "é\né\né");
        // Never inside a character.
        assert_eq!(end_of(&text, 3, 4), "\né");
        assert_eq!(end_of(&text, 3, 3), "\né");
        assert_eq!(end_of(&text, 3, 1), "");
    }
}
