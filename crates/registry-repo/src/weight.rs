//! What text from outside takes in memory once it is parsed, known before
//! it is: a JSON object of one member is 700 bytes for the 8 of
//! `{"a":0}`, so a document within its size limit could take gigabytes.

use std::sync::atomic::{AtomicU64, Ordering};

/// The default of `[limits] max_parsed_doc`.
pub const DEFAULT_ALWAYS: u64 = 64 << 20;

/// What a document may always take. One for the process: the codecs that
/// ask are the types' own, made before any configuration is read.
static ALWAYS: AtomicU64 = AtomicU64::new(DEFAULT_ALWAYS);

/// Sets what a document may take however short it is
/// (`[limits] max_parsed_doc`).
pub fn allow(bytes: u64) {
    ALWAYS.store(bytes, Ordering::Relaxed);
}

/// About what `text` takes as a tree of JSON values. What a string holds
/// is only its text: a readme may be full of braces.
pub fn json(text: &[u8]) -> u64 {
    let (mut objects, mut arrays, mut values) = (0u64, 0u64, 0u64);
    let (mut string, mut escaped) = (false, false);
    for b in text {
        if string {
            string = escaped || *b != b'"';
            escaped = !escaped && *b == b'\\';
            continue;
        }
        match b {
            b'"' => string = true,
            b'{' => objects += 1,
            b'[' => arrays += 1,
            b',' => values += 1,
            _ => {}
        }
    }
    objects * 700 + arrays * 100 + values * 130 + text.len() as u64
}

/// Whether text of `len` bytes may take `weight`: what is [`allow`]ed, and
/// `times` its length more.
pub fn fits(weight: u64, len: usize, times: u64) -> bool {
    let always = ALWAYS.load(Ordering::Relaxed);
    weight <= always.saturating_add((len as u64).saturating_mul(times))
}

/// How many times its length a JSON document may take: seven for the
/// packuments of `next`, `typescript`, `renovate` and `aws-sdk` (December
/// 2026).
pub const JSON_TIMES: u64 = 16;

/// [`fits`] for a JSON document.
pub fn json_fits(text: &[u8]) -> bool {
    fits(json(text), text.len(), JSON_TIMES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_of_little_text_and_many_objects_does_not_fit() {
        let objects = format!("[{}0]", "{\"a\":0},".repeat(200_000));
        assert!(!json_fits(objects.as_bytes()), "1.6 MB, 170 MB parsed");
        assert!(
            json_fits(&objects.as_bytes()[..400_000]),
            "what is small fits"
        );
        let readme = format!(r#"{{"readme":"\"\\\\{}"}}"#, "{,".repeat(500_000));
        assert!(json_fits(readme.as_bytes()), "text is not values");
        let after = format!(r#"["\\",{}0]"#, "{\"a\":0},".repeat(200_000));
        assert!(!json_fits(after.as_bytes()), "a string ends at its quote");
        // As a packument is, at any size.
        let version = r#""1.0.0":{"name":"x","dependencies":{"some-package":"^1.2.3","another-package":"~4.5.6"},"dist":{"shasum":"0123456789012345678901234567890123456789","tarball":"https://registry.example/x/-/x-1.0.0.tgz"}},"#;
        assert!(json_fits(version.repeat(100_000).as_bytes()));
    }
}
